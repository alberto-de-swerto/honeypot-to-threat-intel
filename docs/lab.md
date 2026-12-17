# Operator and demonstration guide

## Environment

The verified setup used Linux containers on an ARM64 Colima VM with two CPUs and 3 GiB RAM. Docker Compose builds the Python worker image and a Wazuh 4.14.5 manager containing the course rules. Cowrie 3.1.12 uses its emulated SSH shell. The lab uses named volumes. Allocate an unused TCP 2222 and 8787 on loopback and an unused Docker-internal 192.0.2.0/24 subnet. On macOS with the dedicated project VM created for this checkout, set `export DOCKER_CONTEXT=colima-honey-intel` before Docker or Make commands. A fresh Linux host can use its ordinary Docker context.

```sh
make up
docker compose ps
docker compose exec -T wazuh /var/ossec/bin/wazuh-control status
make test
```

Only the sensor's replies to inbound sessions may leave its dedicated network namespace. The firewall response worker shares the protected service's namespace. The SIEM and collector have no network. The dashboard reads SQLite through a read-only mount. A separate worker can reach VirusTotal. The manager runs its JSON decoder, rules, log collector and Active Response locally. SQLite supplies the case store. The lab has no dependency on an external indexer.

## Sensor and enrichment

Connect once to `127.0.0.1:2222` with an SSH client to generate a genuine Cowrie connection. The project used an ordinary SFTP transfer of the text `Harmless network security course fixture` followed by a newline. Cowrie stores that file's SHA-256 in the upload log. The collector processes metadata only. Raw captures, including submitted credentials, remain in `cowrie-var`. The collector keeps a small vocabulary of common default credentials readable and converts other credential strings to keyed identifiers. The normalization source is [collect.py](../soc/collect.py).

To enable read-only IP and hash lookups, set `VT_API_KEY` in the ignored `.env`, then run `docker compose up -d enrich`. Lookups use the VirusTotal v3 `ip_addresses` and `files` endpoints. Only globally routable live addresses and observed live digests enter the external queue. The worker stores timestamps for retries, spaces its requests by at least 16 seconds and backs off after rate limiting. Replay uses local fixtures. Without a key, live lookups stay pending and unknown labels appear on the dashboard. The regression suite tests the lookup contract with a local mock. In the authenticated lab check, VirusTotal returned HTTP 200 for the empty-file digest and HTTP 404 for the local SFTP sample. [Lookup evidence](../evidence/virustotal-check.json)

The login rule requires three distinct failed events from one address in a 60-second event-time window. File transfers require a valid SHA-256. A file case requires two or more malicious engine results for the observed hash before automatic containment. Private live source addresses and `ALLOW_CIDRS` are excluded from containment. Add trusted networks as a comma-separated environment value and recreate the response worker. A pre-existing block can last until its ten-minute timeout. Country and family rankings summarize observed sources and provider labels. NAT, incomplete enrichment and shared hosting limit interpretation.

## Verify the measurement

```sh
mkdir -p runtime/results
make demo > runtime/results/benchmark.json
docker compose run --rm -T benchmark python -m soc.benchmark --delay 0 > runtime/results/zero-delay.json
make witness > runtime/results/firewall-check.json
docker compose exec -T response nft list chain inet honey input
```

Every positive trial contains either three failed-login records or one file-transfer record. The collector reads Cowrie-shaped JSON and simplified endpoint records on separate inputs. Both arms receive the same endpoint evidence after the configured delay. Only the sensor arm receives the earlier telemetry. Independent documentation addresses and trial IDs prevent cross-arm correlation. Six positive trials per arm come from three pairs for each of the two categories. A single login failure in each arm serves as a negative control. The case ID collapses repeat signals for the same trial, source and rule. Times use the Linux VM clock. The program exits nonzero for missing containment or a control alert. Inspect the per-trial timestamps and origin as well as the summary.

The witness test needs a fresh or expired block for 192.0.2.10. On Linux the timed set applies to TCP 8080 inside the protected namespace. The service stays available to permitted clients. `docker compose exec -T response nft list table inet honey` shows expiry and drop counters. The kernel rule expires automatically while the historical case retains its confirmation timestamp.

## Run a blinded team drill

1. Ivan Khotulev and Albert Mukhutdinov act as scenario facilitators. Keep the chosen card and exact start time private until scoring. Albert Khechoyan and Kamil Gizzatullin monitor the dashboard, refresh the queue and preserve the first detection and confirmation timestamps.
2. On the facilitator's machine, build the benchmark image once with `docker compose build benchmark`. Run the following in a terminal hidden from defenders. The script selects a random card, injects only its event records and prints a private receipt. It can select a benign single failure.
3. Defenders record their category, evidence UID, source, Wazuh rule and response in a local worksheet. After each decision, reveal the receipt, check for false positives or missed cases and exchange roles for the next round.

```sh
mkdir -p runtime
docker compose run --rm -T benchmark python -m soc.drill >> runtime/private-receipts.ndjson
```

Cases have a default analyst. To update the owner and record review, use the full case ID from the dashboard's evidence view, for example:

```sh
docker compose exec response python -m soc.cases CASE_ID --assign "Kamil Gizzatullin" --status reviewed
```

The video demonstrates the local PoC. A live, team-led blind round can use this procedure. The facilitator receipts should stay private until scoring.

## Multi-day evidence and submission

Leave the local Compose stack running. The sensor's health check verifies a listening socket every 30 seconds. The collector counts successive heartbeats up to 90 seconds apart and pauses for longer gaps. At 72 measured hours the coverage window freezes. The following export contains aggregate event counts from that window. The course report records the shorter completed lab experiments separately.

```sh
mkdir -p runtime/results
curl -fsS http://127.0.0.1:8787/observation.json > runtime/results/observation.json
```

Each member uploads the [PDF report](report.pdf) and the [demo link](https://github.com/alberto-de-swerto/honeypot-to-threat-intel/blob/main/docs/demo.mp4) to Moodle. The editable report is in this repository. Open a pull request with any later collection result and team reflections.

To regenerate the four-page report after a new benchmark, install the optional `reportlab` package in a Python environment, edit [the report source](report.py) and run `python docs/report.py`. The table reads the two committed benchmark JSON files. Review the interpretation when replacing those measurements.
