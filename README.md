# Clownfish DAG-BFT Testbed Artifact

This repository contains a Go testbed for measuring DAG-BFT throughput and latency with Docker and AWS EC2.

- Clownfish, Clownfish with timeout certificates, Balanced Clownfish, and Multi-leader Clownfish
- Sailfish and Multi-leader Sailfish
- Angelfish and Bullshark

By default, each replica runs a consensus primary and a worker that disseminates transactions.

## Repository Structure

- `example/` contains the local and remote configurations.
- `src/consensus/` contains the protocols and shared DAG components.
- `src/node/`, `src/network/`, and `src/worker/` handle replica execution, networking, and transaction processing.
- `src/byzantine/` and `src/directpayload/` support targeted censorship and direct payload experiments.
- `src/runner/` contains the launcher and node agent.
- `src/utils/` provides cryptographic and serialization utilities.

## Requirements

Install Go 1.25 or later and Docker with Linux container support. Run all commands from the repository root.

```bash
go build -o bin/clownfish ./src/runner/launcher
```

## Local Smoke Check

The launcher builds the node image from `Dockerfile.node` and starts four Clownfish replicas using [example/local/run.json](example/local/run.json). Each worker waits for 40 of its transactions to commit.

```bash
./bin/clownfish batchRun -d example/local
```

## Remote Experiments

The [remote example](example/remote/run.json) runs 50 Clownfish replicas across five AWS regions, with ten Ubuntu 22.04 `c5a.2xlarge` instances per region. Each primary and its worker share a 100 Mbps link. Each worker generates 100 transactions per second (256 bytes each), for a total of 5,000 TPS.

Configure the AWS CLI, SSH, and Docker Buildx. In `example/remote/run.json`, fill in the image registry and tag, key pair name, experiment ID, and Ubuntu x86-64 AMI for each region. The launcher pushes the node image to the registry and starts the EC2 instances.

```bash
./bin/clownfish batchRun -d example/remote
```

## Experiment Settings

For each experiment, start with [example/remote/run.json](example/remote/run.json), edit `config_gen_param`, and run the same `batchRun` command.

### Single leader

The default configuration runs Clownfish with one leader per round. Set `-consensus` to `clownfish_balance` for balanced broadcast or `sailfish` for comparison. Increase `-worker.arrivalRate` to raise the input rate per worker.

### Crash failures

Append `"-crash.enabled", "true"` to silence 16 replicas across the five regions from startup. A failed replica leads rounds 1, 4, 7, and so on. Use `clownfish_tc` as the `-consensus` value to run Clownfish with timeout certificates.

### Byzantine failures

The targeted censorship experiment uses 16 Byzantine replicas, 16 targets, and 18 other replicas. Keep the region order in the remote example and generate the two files below.

<details>
<summary>Generate roles.json and schedule.json with jq</summary>

```bash
r=example/remote
jq -n '{
  enabled: true,
  byzantine: ([0,2,5,6,7,9] + [range(10;20)]),
  targets: ([20,23,25,27,28,29] + [range(40;50)])
}' > "$r/roles.json"

jq --slurpfile roles "$r/roles.json" '
  $roles[0].byzantine as $b | $roles[0].targets as $t |
  {pattern: "UTBUBBTUBTBB", phase_offset: 11,
   regions: [.aws_node_configs[] | . as $g | range($g.num) | $g.region],
   roles: {B: $b, T: $t, U: ([range(50)] - $b - $t)}}
' "$r/run.json" > "$r/schedule.json"
```

</details>

Append these pairs to `config_gen_param` for Clownfish.

```json
"-byzantine.roles", "example/remote/roles.json",
"-leader.roleSchedule", "example/remote/schedule.json",
"-clownfish.roundSyncMode", "newround_prev_round",
"-primary.fetchRetryMs", "1000",
"-worker.fetchRetryMs", "1000"
```

For an all-honest run with the same leader schedule, set `enabled` to `false` in `roles.json`.

### Multi-leader

Replace `"-consensus", "clownfish"` with these two pairs to run Multi-leader Clownfish with 16 leaders per round.

```json
"-consensus", "multi_clownfish",
"-node.multiLeaderCount", "F"
```

Use `"2F"` for 32 leaders or switch to `multi_sailfish` for comparison. To enable balanced broadcast on the main leader in Multi-leader Clownfish, append `"-node.multiLeaderMainBalancedBroadcast", "true"`.

Run `./bin/clownfish configGen -help` for the full list of flags.

## Output

For worker runs, `default/output/avg_output.out` under the directory passed to `-d` reports the following metrics.

| Field | Meaning |
| --- | --- |
| `avg_committed` | Mean number of committed transactions per reporting worker |
| `throughput_txs_s` | Unique transactions committed per second |
| `avg_e2e_latency_ms` | Mean end-to-end transaction latency in milliseconds |
| `avg_consensus_latency_ms` | Mean time from proposal creation to commit in milliseconds |
