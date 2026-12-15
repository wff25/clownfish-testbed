package main

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var pinnedImage = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[a-f0-9]{64}$`)

func shellLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

// Refresh the service on reused instances to pick up the pinned image.
func payloadServiceCommand(c RunConfig) (string, error) {
	if !pinnedImage.MatchString(c.DockerImage) {
		return "", fmt.Errorf("direct payload AWS runs require immutable registry/image@sha256:digest")
	}
	script := "#!/bin/sh\nset -eu\nexec docker run --rm --name clownfish-node --network host --env-file /etc/clownfish-node.env " + shellLiteral(c.DockerImage) + "\n"
	environment := "NODE_MODE=remote\nCTRL_PORT=" + strconv.Itoa(c.CtrlPort) + "\n"
	cmd := "set -eu\nsudo cloud-init status --wait >/dev/null\nsudo systemctl stop clownfish-node\nsudo docker pull " + shellLiteral(c.DockerImage) + "\n"
	cmd += "printf %s " + shellLiteral(script) + " | sudo tee /usr/local/bin/clownfish-node.sh >/dev/null\nsudo chmod +x /usr/local/bin/clownfish-node.sh\n"
	cmd += "printf %s " + shellLiteral(environment) + " | sudo tee /etc/clownfish-node.env >/dev/null\nsudo systemctl restart clownfish-node\n"
	cmd += "expected=$(sudo docker image inspect " + shellLiteral(c.DockerImage) + " --format '{{.Id}}')\n"
	cmd += "for attempt in $(seq 1 30); do actual=$(sudo docker inspect clownfish-node --format '{{.Image}}' 2>/dev/null || true); if [ \"$actual\" = \"$expected\" ]; then sudo docker inspect clownfish-node --format '{{json .}}'; exit 0; fi; sleep 1; done\nexit 1\n"
	return cmd, nil
}

func refreshPayloadServices(cwd string, c RunConfig, instances []Instance, dir string) error {
	command, err := payloadServiceCommand(c)
	if err != nil {
		return err
	}
	if err = waitRemoteSSHReady(cwd, c, instances); err != nil {
		return err
	}
	type result struct {
		id  int
		err error
	}
	ch := make(chan result, len(instances))
	for _, ins := range instances {
		go func(ins Instance) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			b, e := exec.CommandContext(ctx, "ssh", remoteSSHArgs(cwd, c, ins, command)...).CombinedOutput()
			if e != nil {
				ch <- result{ins.Index, fmt.Errorf("refresh pinned image node %d: %w: %s", ins.Index, e, b)}
				return
			}
			// Keep Docker configuration in the ignored results directory.
			e = writeAtomicJSON(filepath.Join(dir, fmt.Sprintf("image-%d.json", ins.Index)), map[string]any{"node_id": ins.Index, "requested_image": c.DockerImage, "inspection": string(b), "verified_at": time.Now().UTC().Format(time.RFC3339Nano)})
			ch <- result{ins.Index, e}
		}(ins)
	}
	var first error
	for range instances {
		r := <-ch
		if r.err != nil && first == nil {
			first = r.err
		}
	}
	return first
}
