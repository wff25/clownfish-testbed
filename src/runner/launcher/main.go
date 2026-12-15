package main

import (
	"flag"
	"os"
)

func main() {
	flag.Usage = func() {
		println("Usage:", os.Args[0], "<command> [options]")
		println()
		println("Commands:")
		println("  run        Run the experiment")
		println("  stop       Stop existing containers")
		println("  configGen  Generate config files")
		println("  batchRun   Run batch experiments with varying parameters")
	}
	help := flag.Bool("h", false, "show help")
	flag.Parse()
	if *help || len(flag.Args()) < 1 {
		flag.Usage()
		return
	}

	args := flag.Args()
	for len(args) > 0 {
		switch args[0] {
		case "run":
			args = run(args[1:])
		case "stop":
			args = stop(args[1:])
		case "configGen":
			args = configGen(args[1:])
		case "batchRun":
			args = batchRun(args[1:])

		default:
			println("Unknown command:", args[0])
			return
		}
	}
}
