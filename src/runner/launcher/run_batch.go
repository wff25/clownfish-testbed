package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"clownfish/src/node"
	"clownfish/src/utils/serialize"
)

func batchRun(args []string) []string {
	remainingArgs, err := batchRunErr(args)
	if err != nil {
		log.Println("Failed to run batch experiment:", err)
		os.Exit(1)
	}
	return remainingArgs
}

func batchRunErr(args []string) ([]string, error) {
	fSet := flag.NewFlagSet("batchRun", flag.ExitOnError)

	runningDir := fSet.String("d", "test", "running directory")
	configFile := fSet.String("c", "run.json", "batch run config file")
	fromExpIdx := fSet.Int("fromExpIdx", 0, "experiment index to start with (inclusive)")
	readSummary := fSet.Bool("readSummary", false, "read summary of a batch run from output files and exit")
	noBuild := fSet.Bool("noBuild", false, "skip building docker image")
	noInit := fSet.Bool("noInit", false, "skipping initializing aws settings in remote mode")
	noReboot := fSet.Bool("noReboot", false, "do not reboot already-running instances in remote mode")

	fSet.Parse(args)

	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("failed to get current working directory: %w", err)
	}
	configPath := filepath.Join(cwd, *runningDir, *configFile)
	var config RunConfig
	if err := serialize.ReadJsonFromFile(configPath, &config); err != nil {
		return nil, fmt.Errorf("failed to read batch run config: %w", err)
	}
	if err := validateChangingParams(config.ChangingParamList); err != nil {
		return nil, err
	}

	if *readSummary {
		expIdxList, expList := createParamList(config.ChangingParamList)

		Summary := make([]struct {
			Params []string  `json:"params"`
			Value  AvgOutput `json:"value"`
		}, len(expList))
		for expID, exp := range expList {
			p := *runningDir
			for i, param := range config.ChangingParamList {
				p = filepath.Join(p, fmt.Sprintf("%d%s-%s", expIdxList[expID][i], param.Param, exp[i]))
			}
			params := displayParamList(config.ChangingParamList, expIdxList[expID], exp)
			Summary[expID].Params = params
			avgOutput, err := aggregateExperimentOutputFromRaw(cwd, p)
			if err != nil {
				return nil, fmt.Errorf("failed to aggregate experiment output from raw files %s: %w", filepath.Join(cwd, p, "output"), err)
			}
			Summary[expID].Value = avgOutput
		}

		summaryPath := filepath.Join(cwd, *runningDir, "summary.json")
		if err := serialize.WriteJsonToFile(summaryPath, &Summary); err != nil {
			return nil, fmt.Errorf("failed to write summary file: %w", err)
		}
		log.Println("Batch run summary saved at:", summaryPath)
		return fSet.Args(), nil
	}

	if config.RemoteMode {
		err = runBatchRemote(config, *runningDir, *noBuild, *noInit, *noReboot, *fromExpIdx)
	} else {
		err = runBatchLocal(config, *runningDir, *noBuild, *fromExpIdx)
	}
	if err != nil {
		return nil, err
	}

	return fSet.Args(), nil
}

func aggregateExperimentOutputFromRaw(cwd string, experimentDir string) (AvgOutput, error) {
	var nodeConfig node.NodeConfig
	nodeConfigPath := filepath.Join(cwd, experimentDir, "node.json")
	if err := serialize.ReadJsonFromFile(nodeConfigPath, &nodeConfig); err != nil {
		return AvgOutput{}, fmt.Errorf("failed to read node config %s: %w", nodeConfigPath, err)
	}

	outputDir := filepath.Join(cwd, experimentDir, "output")
	outputFiles, err := filepath.Glob(filepath.Join(outputDir, "output-*.out"))
	if err != nil {
		return AvgOutput{}, fmt.Errorf("failed to list raw worker outputs: %w", err)
	}
	if len(outputFiles) == 0 {
		return AvgOutput{}, fmt.Errorf("no raw worker outputs found in %s", outputDir)
	}
	outputs, err := readWorkerOutputsFromDirSkipping(outputDir, crashNodeIDSet(nodeConfig))
	if err != nil {
		return AvgOutput{}, err
	}

	avgOutput, err := aggregateAndValidateWorkerOutputs(outputs)
	if err != nil {
		return AvgOutput{}, err
	}
	if err := serialize.WriteJsonToFile(filepath.Join(outputDir, "avg_output.out"), &avgOutput); err != nil {
		return AvgOutput{}, fmt.Errorf("failed to rewrite avg output: %w", err)
	}
	return avgOutput, nil
}

func createParamList(paramList []ChangingParam) ([][]int, [][]string) {
	outputIdxLists := make([][]int, 0)
	idxListNow := make([]int, len(paramList))
	outputLists := make([][]string, 0)
	listNow := make([]string, len(paramList))

	var createList func(int)
	createList = func(pos int) {
		if pos >= len(paramList) {
			newIdxList := make([]int, len(idxListNow))
			copy(newIdxList, idxListNow)
			outputIdxLists = append(outputIdxLists, newIdxList)
			newList := make([]string, len(listNow))
			copy(newList, listNow)
			outputLists = append(outputLists, newList)
			return
		}

		for i, v := range paramList[pos].Values {
			idxListNow[pos] = i
			listNow[pos] = v
			createList(pos + 1)
		}
	}

	createList(0)
	return outputIdxLists, outputLists
}

func displayParamList(paramList []ChangingParam, idxs []int, values []string) []string {
	result := make([]string, 0, len(paramList)*2)
	for i, param := range paramList {
		if i >= len(values) || i >= len(idxs) {
			continue
		}
		result = append(result, fmt.Sprintf("%s=%s", param.Param, values[i]))
		conditionalArgs := conditionalParamsForValue(param, values[i])
		for j := 0; j < len(conditionalArgs); j += 2 {
			result = append(result, fmt.Sprintf("%s=%s", conditionalArgs[j], conditionalArgs[j+1]))
		}
		for _, subParam := range param.SubParams {
			subValue, ok := selectedSubParamValue(subParam, idxs[i])
			if !ok {
				continue
			}
			result = append(result, fmt.Sprintf("%s=%s", subParam.Param, subValue))
		}
	}
	return result
}
