open Common
open Lwt.Infix
module C = Cohttp
module CLU = Cohttp_lwt_unix

(*****************************************************************************)
(* Prelude *)
(*****************************************************************************)
(* 'opengrep server' subcommand implementation.
 *
 * This implements an HTTP server that accepts scan requests via POST to /scan.
 * The server is initialized with rules at startup and uses them for all scans.
 *)

(*****************************************************************************)
(* Types *)
(*****************************************************************************)

type caps =
  < Cap.stdout
  ; Cap.network
  ; Cap.tmp
  ; Cap.fork
  ; Cap.time_limit
  ; Cap.memory_limit >

(* Server state holding the initialized rules *)
type server_state = {
  rules : Rule.rule list;
  rules_and_origins : Rule_fetching.rules_and_origin list;
  scan_conf_base : Scan_CLI.conf;
}

(*****************************************************************************)
(* JSON parsing *)
(*****************************************************************************)

(* Request body schema: {"directory": "/path/to/scan"} *)
let parse_scan_request (body : string) : (Fpath.t, string) result =
  try
    let json = Yojson.Basic.from_string body in
    match Yojson.Basic.Util.member "directory" json with
    | `String dir -> Ok (Fpath.v dir)
    | _ -> Error "Missing or invalid 'directory' field in request body"
  with
  | Yojson.Json_error msg -> Error (spf "Invalid JSON: %s" msg)
  | e -> Error (spf "Error parsing request: %s" (Printexc.to_string e))

(*****************************************************************************)
(* Scan execution *)
(*****************************************************************************)

(* Execute a scan on the specified directory using the server state *)
let execute_scan (caps : < caps ; .. >) (state : server_state)
    (directory : Fpath.t) : (string, string) result =
  try
    (* Create a scan configuration based on the server's base config
     * but with the requested directory as target *)
    let scan_conf =
      {
        state.scan_conf_base with
        target_roots = [ Scanning_root.of_fpath directory ];
      }
    in

    (* Get the targets for the scan *)
    let targets_and_skipped =
      Find_targets.get_target_fpaths scan_conf.targeting_conf
        scan_conf.target_roots
    in

    (* Create a profiler for this scan *)
    let profiler = Profiler.make () in
    Profiler.start profiler ~name:"total_time";

    (* Run the scan *)
    let result =
      Scan_subcommand.check_targets_with_rules
        (caps
          :> < Cap.stdout
             ; Cap.chdir
             ; Cap.tmp
             ; Cap.fork
             ; Cap.time_limit
             ; Cap.memory_limit >)
        scan_conf profiler state.rules_and_origins targets_and_skipped
    in

    Profiler.stop_ign profiler ~name:"total_time";

    (* Format the result as JSON *)
    match result with
    | Error exit_code ->
        Error
          (spf "Scan failed with exit code %d: %s"
             (Exit_code.to_int exit_code)
             exit_code.description)
    | Ok (_rules, _res, cli_output) ->
        (* Return the JSON output *)
        let json_str = Semgrep_output_v1_j.string_of_cli_output cli_output in
        Ok json_str
  with
  | e ->
      let trace = Printexc.get_backtrace () in
      Error (spf "Scan execution error: %s\n%s" (Printexc.to_string e) trace)

(*****************************************************************************)
(* HTTP request handlers *)
(*****************************************************************************)

let handle_scan_request (caps : < caps ; .. >) (state : server_state)
    (body : Cohttp_lwt.Body.t) : (C.Response.t * Cohttp_lwt.Body.t) Lwt.t =
  Cohttp_lwt.Body.to_string body >>= fun body_str ->
  match parse_scan_request body_str with
  | Error msg ->
      let response_body = spf {|{"error": "%s"}|} msg in
      let response =
        C.Response.make ~status:`Bad_request
          ~headers:(C.Header.init_with "Content-Type" "application/json")
          ()
      in
      Lwt.return (response, Cohttp_lwt.Body.of_string response_body)
  | Ok directory -> (
      match execute_scan caps state directory with
      | Error msg ->
          let response_body = spf {|{"error": "%s"}|} msg in
          let response =
            C.Response.make ~status:`Internal_server_error
              ~headers:(C.Header.init_with "Content-Type" "application/json")
              ()
          in
          Lwt.return (response, Cohttp_lwt.Body.of_string response_body)
      | Ok json_output ->
          let response =
            C.Response.make ~status:`OK
              ~headers:(C.Header.init_with "Content-Type" "application/json")
              ()
          in
          Lwt.return (response, Cohttp_lwt.Body.of_string json_output))

let callback (caps : < caps ; .. >) (state : server_state)
    (_conn : CLU.Server.conn) (req : C.Request.t) (body : Cohttp_lwt.Body.t) :
    (C.Response.t * Cohttp_lwt.Body.t) Lwt.t =
  let uri = C.Request.uri req in
  let path = Uri.path uri in
  let meth = C.Request.meth req in

  match (meth, path) with
  | `POST, "/scan" -> handle_scan_request caps state body
  | `GET, "/" ->
      let response_body =
        {|{"status":"ok","message":"Opengrep server is running","endpoints":["/scan"]}|}
      in
      let response =
        C.Response.make ~status:`OK
          ~headers:(C.Header.init_with "Content-Type" "application/json")
          ()
      in
      Lwt.return (response, Cohttp_lwt.Body.of_string response_body)
  | _ ->
      let response_body = {|{"error":"Not found"}|} in
      let response =
        C.Response.make ~status:`Not_found
          ~headers:(C.Header.init_with "Content-Type" "application/json")
          ()
      in
      Lwt.return (response, Cohttp_lwt.Body.of_string response_body)

(*****************************************************************************)
(* Server initialization *)
(*****************************************************************************)

let initialize_rules (caps : < Cap.network ; Cap.tmp >)
    (conf : Server_CLI.conf) : Rule_fetching.rules_and_origin list =
  Logs.app (fun m -> m "Loading rules...");
  let rules_source = Rules_source.Configs conf.rules_config in

  (* Create the wait hook for our progress indicator *)
  let spinner_ls =
    if Console_Spinner.should_show_spinner () then
      [ Console_Spinner.spinner_async () ]
    else []
  in

  (* Fetch the rules *)
  let rules_and_origins =
    Rule_fetching.rules_from_rules_source_async ~rewrite_rule_ids:true
      ~strict:false
      (caps :> < Cap.network ; Cap.tmp >)
      rules_source
  in

  let rules_and_origins, _errors =
    Lwt_platform.run (Lwt.pick (rules_and_origins :: spinner_ls))
  in

  (* Don't abort on errors here - they'll be handled by partition_rules_and_invalid
   * just like the scan command does *)
  let rule_count = List.length rules_and_origins in
  Logs.app (fun m -> m "Loaded %d rule config(s)" rule_count);
  rules_and_origins

let create_base_scan_conf (conf : Server_CLI.conf) : Scan_CLI.conf =
  (* Create a base scan configuration that will be reused for each scan *)
  {
    Scan_CLI.default with
    rules_source = Rules_source.Configs conf.rules_config;
    core_runner_conf =
      {
        Scan_CLI.default.core_runner_conf with
        num_jobs = conf.num_jobs;
        timeout = conf.timeout;
        max_memory_mb = conf.max_memory_mb;
        strict = false; (* Don't fail on non-fatal rule errors *)
      };
    targeting_conf =
      {
        Scan_CLI.default.targeting_conf with
        max_target_bytes = conf.max_target_bytes;
      };
    common = conf.common;
    (* Output as JSON *)
    output_conf =
      {
        Scan_CLI.default.output_conf with
        output_format = Output_format.Json;
        strict = false; (* Don't fail on warnings *)
      };
  }

(*****************************************************************************)
(* Main server loop *)
(*****************************************************************************)

let run_server (caps : < caps ; .. >) (conf : Server_CLI.conf) : Exit_code.t =
  (* Initialize logging *)
  CLI_common.setup_logging ~force_color:false ~level:conf.common.logging_level;

  Logs.app (fun m -> m "Opengrep Server starting...");
  Logs.app (fun m -> m "Version: %s" Version.version);

  (* Load and validate rules at server startup *)
  let rules_and_origins =
    initialize_rules (caps :> < Cap.network ; Cap.tmp >) conf
  in

  let rules, _invalid_rules =
    Rule_fetching.partition_rules_and_invalid rules_and_origins
  in

  (match rules with
  | [] -> Error.abort "No valid rules found. Cannot start server."
  | _ -> ());

  (* Create base scan configuration *)
  let scan_conf_base = create_base_scan_conf conf in

  (* Create server state *)
  let state = { rules; rules_and_origins; scan_conf_base } in

  (* Start the HTTP server *)
  let host = conf.host in
  let port = conf.port in

  Logs.app (fun m ->
      m "Server ready and listening on http://%s:%d" host port);
  Logs.app (fun m -> m "Send POST requests to http://%s:%d/scan" host port);
  Logs.app (fun m ->
      m "Example: curl -X POST http://%s:%d/scan -H \"Content-Type: \
         application/json\" -d '{\"directory\":\"./code\"}'"
        host port);

  let server =
    CLU.Server.create
      ~mode:(`TCP (`Port port))
      (CLU.Server.make ~callback:(callback caps state) ())
  in

  (* Run the server *)
  try
    Lwt_main.run server;
    Logs.app (fun m -> m "Server stopped");
    Exit_code.ok ~__LOC__
  with
  | e ->
      Logs.err (fun m ->
          m "Server error: %s" (Printexc.to_string e));
      Exit_code.fatal ~__LOC__

(*****************************************************************************)
(* Entry point *)
(*****************************************************************************)

let run_conf (caps : < caps ; .. >) (conf : Server_CLI.conf) : Exit_code.t =
  run_server caps conf

let main (caps : < caps ; .. >) (argv : string array) : Exit_code.t =
  let conf = Server_CLI.parse_argv argv in
  run_conf caps conf
