package main

import (
	"context"
	"flag"
	"log"
	"os"
	"strings"

	"clownfish/src/runner/launcher/aws"
)

func stop(args []string) []string {
	fSet := flag.NewFlagSet("stop", flag.ExitOnError)

	remote := fSet.Bool("remote", false, "stop remote nodes")
	fSet.BoolVar(remote, "r", false, "stop remote nodes")

	prefix := fSet.String("prefix", "clownfish-node-", "node prefix")
	fSet.StringVar(prefix, "p", "clownfish-node-", "node prefix")

	regions := make([]string, 0)
	fSet.Func("regions", "comma-separated list of regions (only for remote stop)", func(s string) error {
		regions = strings.Split(s, ",")
		return nil
	})
	tagKey := fSet.String("tagKey", "Project", "tag key to identify instances (only for remote stop)")
	fSet.StringVar(tagKey, "k", "Project", "tag key to identify instances (only for remote stop)")
	tagValue := fSet.String("tagValue", "clownfish-artifact", "tag value to identify instances (only for remote stop)")
	fSet.StringVar(tagValue, "v", "clownfish-artifact", "tag value to identify instances (only for remote stop)")
	terminate := fSet.Bool("terminate", false, "terminate instances instead of stopping (only for remote stop)")
	expKey := fSet.String("expKey", "", "tag key to identify experiment (only for remote stop)")
	expValue := fSet.String("expValue", "", "tag value to identify experiment (only for remote stop)")

	fSet.Parse(args)
	failed := false

	if *remote {
		log.Println("Stopping or Terminating remote nodes with tag", *tagKey, "=", *tagValue, "and", *expKey, "=", *expValue, "in regions", regions)
		tags := map[string]string{*tagKey: *tagValue}
		if *expKey != "" && *expValue != "" {
			tags[*expKey] = *expValue
		}
		for _, region := range regions {
			if *terminate {
				log.Println("Terminating instances in region:", region)
				err := aws.TerminateInstancesByTags(context.Background(), region, tags)
				if err != nil {
					log.Println("Failed to terminate remote instances in region", region, ":", err)
					failed = true
				}
				continue
			} else {
				log.Println("Stopping instances in region:", region)
				err := aws.StopInstancesByTags(context.Background(), region, tags)
				if err != nil {
					log.Println("Failed to stop remote instances in region", region, ":", err)
					failed = true
				}
			}
		}
	} else {
		log.Println("Stopping existing containers with prefix:", *prefix)
		if err := stopContainersByPrefix(*prefix); err != nil {
			log.Println(err)
			failed = true
		}
	}

	if failed {
		os.Exit(1)
	}
	return fSet.Args()
}
