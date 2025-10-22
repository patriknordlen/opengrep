open Common
module Arg = Cmdliner.Arg
module Term = Cmdliner.Term
module Cmd = Cmdliner.Cmd

(*****************************************************************************)
(* Prelude *)
(*****************************************************************************)
(* 'opengrep server' command-line arguments processing. *)

(*****************************************************************************)
(* Types and constants *)
(*****************************************************************************)

type conf = {
  (* Server configuration *)
  host : string;
  port : int;
  (* Scan configuration - rules must be initialized *)
  rules_config : string list;
  (* Other core scanning options *)
  num_jobs : int;
  timeout : float;
  max_memory_mb : int;
  max_target_bytes : int;
  (* Common options *)
  common : CLI_common.conf;
}
[@@deriving show]

let default : conf =
  {
    host = "127.0.0.1";
    port = 8080;
    rules_config = [ "auto" ];
    num_jobs = Core_runner.default_conf.num_jobs;
    timeout = Core_runner.default_conf.timeout;
    max_memory_mb = Core_runner.default_conf.max_memory_mb;
    max_target_bytes = Find_targets.default_conf.max_target_bytes;
    common =
      {
        profile = false;
        logging_level = Some Logs.Info;
        maturity = Maturity.Experimental;
      };
  }

(*****************************************************************************)
(* Command-line flags *)
(*****************************************************************************)

let o_host : string Term.t =
  let info =
    Arg.info [ "host" ]
      ~doc:"Host address to bind the HTTP server to. Defaults to 127.0.0.1."
  in
  Arg.value (Arg.opt Arg.string default.host info)

let o_port : int Term.t =
  let info =
    Arg.info [ "port"; "p" ]
      ~doc:"Port number to bind the HTTP server to. Defaults to 8080."
  in
  Arg.value (Arg.opt Arg.int default.port info)

let o_config : string list Term.t =
  let info =
    Arg.info [ "c"; "f"; "config" ]
      ~doc:
        {|YAML configuration file, directory of YAML files ending in .yml|.yaml,
URL of a configuration file, or Semgrep registry entry name.
The server will be initialized with these rules and use them for all scans.
Multiple --config options can be specified.|}
  in
  Arg.value (Arg.opt_all Arg.string default.rules_config info)

let o_num_jobs : int Term.t =
  let info =
    Arg.info [ "j"; "jobs" ]
      ~doc:
        "Number of cores to use for parallel scanning. Defaults to the number \
         of cores detected on the system."
  in
  Arg.value (Arg.opt Arg.int default.num_jobs info)

let o_timeout : float Term.t =
  let info =
    Arg.info [ "timeout" ]
      ~doc:
        (spf
           "Maximum time to spend running a rule on a single file in seconds. \
            Defaults to %.1f s."
           default.timeout)
  in
  Arg.value (Arg.opt Arg.float default.timeout info)

let o_max_memory_mb : int Term.t =
  let info =
    Arg.info [ "max-memory" ]
      ~doc:
        "Maximum system memory in MiB to use when running a rule on a single \
         file. Defaults to 0 (no limit)."
  in
  Arg.value (Arg.opt Arg.int default.max_memory_mb info)

let o_max_target_bytes : int Term.t =
  let info =
    Arg.info [ "max-target-bytes" ]
      ~doc:
        (spf
           "Maximum size for a file to be scanned. Files larger than this will \
            be ignored. Defaults to %d bytes."
           default.max_target_bytes)
  in
  Arg.value (Arg.opt Cmdliner_.number_of_bytes_converter default.max_target_bytes info)

(*****************************************************************************)
(* Turn argv into a conf *)
(*****************************************************************************)

let cmdline_term : conf Term.t =
  let combine host port rules_config num_jobs timeout max_memory_mb
      max_target_bytes common =
    {
      host;
      port;
      rules_config;
      num_jobs;
      timeout;
      max_memory_mb;
      max_target_bytes;
      common;
    }
  in
  Term.(
    const combine $ o_host $ o_port $ o_config $ o_num_jobs $ o_timeout
    $ o_max_memory_mb $ o_max_target_bytes $ CLI_common.o_common)

let doc = "run opengrep as an HTTP server"

let man : Cmdliner.Manpage.block list =
  [
    `S Cmdliner.Manpage.s_description;
    `P
      "Starts an HTTP server that accepts scan requests via POST to /scan \
       endpoint.";
    `P "The server is initialized with the specified rules configuration.";
    `P "Example usage:";
    `Pre "  opengrep server --config auto";
    `Pre
      "  curl -X POST http://localhost:8080/scan -H \"Content-Type: \
       application/json\" -d '{\"directory\":\"./code\"}'";
    `P "For more information about Opengrep, go to https://opengrep.dev.";
  ]
  @ CLI_common.help_page_bottom

let cmdline_info : Cmd.info = Cmd.info "opengrep server" ~doc ~man

(*****************************************************************************)
(* Entry point *)
(*****************************************************************************)

let parse_argv (argv : string array) : conf =
  let cmd : conf Cmd.t = Cmd.v cmdline_info cmdline_term in
  CLI_common.eval_value ~argv cmd
