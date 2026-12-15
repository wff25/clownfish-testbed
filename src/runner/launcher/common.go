package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"clownfish/src/runner/launcher/aws"
)

type KeyPairs struct {
	PublicKey        []byte   `json:"public_key"`
	KeyShares        [][]byte `json:"key_shares"`
	SupportPublicKey []byte   `json:"support_public_key,omitempty"`
	SupportKeyShares [][]byte `json:"support_key_shares,omitempty"`
}

func runCMD(cmd string, args ...string) {
	if err := runCMDResult(cmd, args...); err != nil {
		log.Println(err)
		os.Exit(1)
	}
}

func runCMDSilent(cmd string, args ...string) {
	if err := runCMDSilentResult(cmd, args...); err != nil {
		log.Println(err)
		os.Exit(1)
	}
}

func runCMDResult(cmd string, args ...string) error {
	c := exec.Command(cmd, args...)
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("command failed: %s %v: %w", cmd, args, err)
	}
	return nil
}

func runCMDSilentResult(cmd string, args ...string) error {
	c := exec.Command(cmd, args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	c.Stdout = &stdout
	c.Stderr = &stderr
	if err := c.Run(); err != nil {
		msg := fmt.Sprintf("command failed: %s %v: %v", cmd, args, err)
		if stderrText := strings.TrimSpace(stderr.String()); stderrText != "" {
			msg += "; stderr: " + stderrText
		} else if stdoutText := strings.TrimSpace(stdout.String()); stdoutText != "" {
			msg += "; stdout: " + stdoutText
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func remoteInitRegions(regions []string, VPCCIDR, SubnetCIDR string, SubnetInterval int, KeyName, TagKey, TagValue string, CtrlPort, P2PPort int, KeyDir string) error {
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("failed to get current working directory: %w", err)
	}

	errorCh := make(chan error, len(regions))
	for _, region := range regions {
		go func(region string) {
			vpcID, _, _, _, err := aws.EnsureNetwork(context.Background(), region,
				VPCCIDR, SubnetCIDR, SubnetInterval,
				TagKey, TagValue)
			if err != nil {
				errorCh <- fmt.Errorf("failed to ensure network in region %s: %w", region, err)
				return
			}
			_, err = aws.EnsureSecurityGroup(context.Background(), region, vpcID,
				"clownfish-sg", "CLOWNFISH Security Group",
				TagKey, TagValue)
			if err != nil {
				errorCh <- fmt.Errorf("failed to ensure security group in region %s: %w", region, err)
				return
			}
			sg, err := aws.DescribeSecurityGroupByTag(context.Background(), region, vpcID,
				TagKey, TagValue)
			if err != nil {
				errorCh <- fmt.Errorf("failed to describe security group in region %s: %w", region, err)
				return
			}
			err = aws.EnsureIngressRules(context.Background(), region, sg[0],
				[]aws.IngressRule{
					{
						Protocol: "tcp",
						FromPort: 22,
						ToPort:   22,
						Cidr:     "0.0.0.0/0",
					},
					{
						Protocol: "tcp",
						FromPort: CtrlPort,
						ToPort:   CtrlPort,
						Cidr:     "0.0.0.0/0",
					},
					{
						Protocol: "tcp",
						FromPort: P2PPort,
						ToPort:   P2PPort + 1,
						Cidr:     "0.0.0.0/0",
					},
				},
			)
			if err != nil {
				errorCh <- fmt.Errorf("failed to ensure ingress rules in region %s: %w", region, err)
				return
			}
			kp, err := aws.EnsureKeyPair(context.Background(), region,
				KeyName, TagKey, TagValue)
			if err != nil {
				errorCh <- fmt.Errorf("failed to ensure key pair in region %s: %w", region, err)
				return
			}
			if kp.KeyMaterial != "" {
				err = os.MkdirAll(filepath.Join(cwd, KeyDir), 0700)
				if err != nil {
					errorCh <- fmt.Errorf("failed to create key directory in region %s: %w", region, err)
					return
				}
				err = aws.SavePrivateKey(filepath.Join(cwd, KeyDir, region+"_"+TagValue+".pem"), kp.KeyMaterial)
				if err != nil {
					errorCh <- fmt.Errorf("failed to save private key in region %s: %w", region, err)
				}
			}
			errorCh <- nil
		}(region)
	}

	for range regions {
		if err := <-errorCh; err != nil {
			return err
		}
	}
	return nil
}
