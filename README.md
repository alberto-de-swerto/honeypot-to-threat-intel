# Honeypot-to-Threat-Intel Pipeline

Network and Cyber Security · Group project · Proposal row 19

A Cowrie SSH sensor feeds a Wazuh manager. Wazuh Active Response opens an assigned case and can apply a ten-minute source-IP block to an internal HTTP service. The included experiment measures when detection and containment happen with and without the sensor feed.

[Project report (PDF)](docs/report.pdf) · [Captioned PoC video (MP4)](docs/demo.mp4) · [Measured trials](evidence/benchmark.json) · [Lab guide](docs/lab.md)

## Run the lab

From a clone of this repository, with Docker Engine or Docker Desktop, Docker Compose v2+, Make and Python 3.9+:

```sh
make test
make up
make demo
```

Open [the analyst dashboard](http://127.0.0.1:8787). Select **Scenario replay** for the paired trials or **Live sensor** for actual Cowrie observations. Select a case ID to inspect its evidence. Refresh to see incoming events. **Live sensor** starts empty on a fresh install. SSH listens on loopback port 2222.

```sh
make witness
```

The witness requests the internal service, emits a labeled local telemetry fixture and requests the service again after Wazuh responds. The expected change is HTTP 200 followed by a connection timeout. Its address remains blocked for ten minutes. The benchmark uses other addresses and can run during that interval.

## Results from the local lab

| Endpoint evidence schedule | Sensor feed | Cases verified | Mean detection | Mean response after alert | Mean onset to containment |
| --- | --- | ---: | ---: | ---: | ---: |
| 8 s after onset | Off | 6/6 | 8.879 s | 0.196 s | 9.075 s |
| 8 s after onset | On | 6/6 | 0.866 s | 0.295 s | 1.161 s |
| Same time as onset | Off | 6/6 | 0.446 s | 0.263 s | 0.709 s |
| Same time as onset | On | 6/6 | 0.446 s | 0.263 s | 0.709 s |

Each experiment used two incident types and two single-failure controls. Neither control opened a case in either experiment. The eight-second lead was an input to the experiment. The measurements describe this deployment and event schedule. Country and family labels in replay are fixtures. A separate local SSH/SFTP session supplied a real Cowrie upload event for a harmless text file. [Zero-delay control](evidence/zero-delay.json) · [Firewall check](evidence/firewall-check.json) · [Local sensor evidence](evidence/sensor-check.json)

## Data collection

At the submission cutoff on **18 December 2026 at 20:00 MSK (17:00 UTC)**, Cowrie had accumulated **30 h 18 min** of verified listener coverage (109,080.8 seconds). There were **zero gaps over 90 seconds**. The window contained one local connection check and generated zero live cases. The SFTP smoke test took place before the window. [Submission snapshot](evidence/observation-submission.json)

The lab binds SSH and the dashboard to loopback. A verified listener heartbeat accumulates the first 72 hours of local observation across restarts. Check [the collection log](http://127.0.0.1:8787/observation.json). It reports the measured duration, gaps and event counts. A sleeping host pauses coverage. The project records a local deployment and synthetic benchmark. Public internet traffic and multi-day findings require a separate observation period.

## Team workflow

Ivan Khotulev, Albert Khechoyan, Kamil Gizzatullin and Albert Mukhutdinov can collaborate through feature branches and pull requests. The owner can invite teammates through repository **Settings → Collaborators**. The report proposes two teams and the lab guide includes a blinded drill.

Run `make down` to stop the stack. Docker keeps the named volumes, case history and observation clock. Host-specific settings and VirusTotal credentials belong in a local `.env`. Only sanitized, deliberately exported evidence belongs in Git.
