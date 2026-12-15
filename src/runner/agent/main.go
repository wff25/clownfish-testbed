package main

import (
	"os"

	"clownfish/src/node"
	"clownfish/src/utils/serialize"
)

func main() {
	mode := os.Getenv("NODE_MODE")
	switch mode {
	case "local":
		startLocal()
	case "remote":
		startAgent()
	default:
		panic("NODE_MODE env variable must be set to 'local' or 'remote'")
	}
	select {}
}

func startLocal() {
	startConfigData := os.Getenv("START_CONFIG")
	if startConfigData == "" {
		panic("START_CONFIG env variable must be set for local mode")
	}
	n := node.NewNode("local")
	startConfig, err := serialize.ParseJson[node.StartConfig]([]byte(startConfigData))
	if err != nil {
		panic(err)
	}
	err = n.Start(*startConfig)
	if err != nil {
		panic(err)
	}
}

func startAgent() {
	ctrlPort := os.Getenv("CTRL_PORT")
	if ctrlPort == "" {
		ctrlPort = "9000"
	}
	n := node.NewNode("remote")
	n.StartCtrlServer(ctrlPort)
}
