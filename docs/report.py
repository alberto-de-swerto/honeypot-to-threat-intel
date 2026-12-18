"""Rebuild with Python 3 and ReportLab: python docs/report.py."""
import json
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Paragraph

DOCS = Path(__file__).resolve().parent
REPO = "https://github.com/alberto-de-swerto/honeypot-to-threat-intel"
EVIDENCE = DOCS.parent / "evidence"
MAIN = json.loads((EVIDENCE / "benchmark.json").read_text())
ZERO = json.loads((EVIDENCE / "zero-delay.json").read_text())
WITNESS = json.loads((EVIDENCE / "firewall-check.json").read_text())
OBSERVATION = json.loads((EVIDENCE / "observation-submission.json").read_text())
W, H = A4
L, R = 47, W - 47
WIDTH = R - L
ink = colors.HexColor("#18392f")
green = colors.HexColor("#21624e")
muted = colors.HexColor("#4f645d")
rule = colors.HexColor("#bac9bf")
tint = colors.HexColor("#edf3e6")
c = Canvas(str(DOCS / "report.pdf"), pagesize=A4)
c.setTitle("Honeypot-to-Threat-Intel Pipeline")
c.setSubject("Network and Cyber Security | Local SecOps proof of concept")


def label(x, y, text, size=8, color=muted):
    c.setFont("Helvetica-Bold", size)
    c.setFillColor(color)
    c.drawString(x, y, text)


def para(y, text, width=WIDTH, x=L, size=10.4, leading=15, color=ink):
    style = ParagraphStyle("body", fontName="Helvetica", fontSize=size, leading=leading, textColor=color)
    p = Paragraph(text, style)
    _, height = p.wrap(width, 1000)
    p.drawOn(c, x, y-height)
    return y-height


def heading(y, text):
    c.setFillColor(ink)
    c.setFont("Times-Bold", 18)
    c.drawString(L, y-18, text)
    return y-28


def link(path, text):
    url = path if path.startswith("https:") else REPO + "/blob/main/" + path
    return f'<link href="{url}" color="#21624e"><u>{text}</u></link>'


def page(n, title, section):
    label(L, H-42, "NETWORK AND CYBER SECURITY")
    c.setFont("Helvetica", 8)
    c.drawRightString(R, H-42, "F26   /   PROPOSAL ROW 19")
    c.setStrokeColor(rule)
    c.line(L, H-53, R, H-53)
    label(L, H-82, section, color=green)
    c.setFillColor(ink)
    c.setFont("Times-Bold", 29)
    c.drawString(L, H-121, title)
    c.setStrokeColor(rule)
    c.line(L, 42, R, 42)
    label(L, 28, "HONEYPOT-TO-THREAT-INTEL PIPELINE", 7)
    c.drawRightString(R, 28, f"{n} / 4")
    return H-144


def row(y, values, widths, height=27, header=False):
    if header:
        c.setFillColor(tint)
        c.rect(L, y-height, sum(widths), height, fill=1, stroke=0)
    x = L
    for value, width in zip(values, widths):
        bottom = para(y-6, str(value), width-13, x+5, 9.1, 12, ink)
        assert bottom >= y-height-1, value
        x += width
    c.setStrokeColor(rule)
    c.setLineWidth(0.4)
    c.line(L, y-height, x, y-height)
    return y-height


def finish(y):
    assert y > 45, f"page overflow: {y}"
    c.showPage()


y = page(1, "Honeypot-to-Threat-Intel Pipeline", "I   /   GOAL AND RESPONSIBILITIES")
y = para(y, "Can a decoy observation give defenders enough lead time to contain a source before the same evidence reaches an internal system?", size=15, leading=21)
y = heading(y-17, "Operational goal")
y = para(y, "Translate SSH authentication and file-transfer records into source IPs, credential patterns and file hashes. Detect two classes of incidents in Wazuh, assign each case to an analyst and automatically enforce a short-lived network rule when its evidence meets the response policy.")
y = heading(y-14, "Team responsibilities")
y = para(y, "The following division is proposed for the team demonstration and continued operation. Facilitators keep the scenario and onset private until the defenders record their findings.")
widths = [128, 83, WIDTH-211]
y = row(y-11, ["Member", "Team", "Responsibility"], widths, 25, True)
for vals in [
    ("Ivan Khotulev", "Facilitation", "Operate Cowrie, check containment of the decoy and record observation coverage."),
    ("Albert Mukhutdinov", "Facilitation", "Select blinded replay cards, retain ground truth and maintain the shared repository."),
    ("Albert Khechoyan", "Defense", "Own authentication cases, verify the rule window and triage repeated login failures."),
    ("Kamil Gizzatullin", "Defense", "Own file cases, check hash corroboration, confirm response and review measurements."),
]:
    y = row(y, vals, widths, 38)
y = heading(y-14, "Delivered evidence")
y = para(y, "A local SSH/SFTP session yielded a real Cowrie upload. The paired replay exercises both incident types and includes a benign control. A separate client checks HTTP reachability before and after containment.")
y = heading(y-10, "Local observation at submission")
hours, minutes = divmod(int(OBSERVATION["verified_seconds"] // 60), 60)
y = para(y, f"At the 18 December 2026 cutoff (20:00 MSK, 17:00 UTC), the loopback SSH listener had accumulated "
            f"<b>{hours} h {minutes} min</b> of verified coverage. Gaps over 90 seconds: "
            f"{OBSERVATION['gaps_over_90s_between_heartbeats']}. Local connection events: "
            f"{OBSERVATION['live_event_counts'].get('connection', 0)}. "
            "The connection was a local check. The SFTP upload preceded this window. "
            + link("evidence/observation-submission.json", "Submission snapshot"))
y = para(y-12, "Project materials: " + " &nbsp; / &nbsp; ".join([link(REPO,"Open repository"), link("docs/demo.mp4","PoC video"), link("docs/lab.md","Reproduction guide")]))
finish(y)

y = page(2, "From sensor event to case", "II   /   EXECUTION PLAN AND METHODOLOGY")
y = para(y, "The experiment runs in Docker on an isolated Linux VM (ARM64, two CPUs, 3 GiB). The SSH port and analyst dashboard bind to loopback. Three trust boundaries separate the decoy, the detector and the protected HTTP service.")
nodes = [("01   OBSERVE","Cowrie / endpoint"), ("02   NORMALIZE","Python collector"), ("03   DETECT","Wazuh manager"), ("04   RESPOND","nftables + case")]
y -= 17
box = (WIDTH-3*13)/4
for i,(tag,name) in enumerate(nodes):
    x=L+i*(box+13)
    c.setFillColor(tint)
    c.roundRect(x, y-50, box, 50, 5, fill=1, stroke=0)
    label(x+8,y-17,tag,7,green)
    label(x+8,y-36,name,9,ink)
    if i != 3:
        c.setStrokeColor(green)
        c.line(x+box+2, y-25, x+box+10, y-25)
        c.line(x+box+7, y-22, x+box+10,y-25)
        c.line(x+box+7, y-28, x+box+10,y-25)
y -= 65
y = para(y, "The collector watches Cowrie JSON plus a separate replay feed. It validates addresses and SHA-256 values, labels sensitive credentials using a keyed digest and deduplicates records in SQLite. An outbox feeds sanitized JSON into Wazuh. A separate lookup worker queries VirusTotal v3 by IP or digest when a key is available.")
y = heading(y-12, "Detection and response policy")
widths=[92,202,WIDTH-294]
y=row(y,["Wazuh rule","Local evidence","Automated decision"],widths,25,True)
y=row(y,["100111<br/>Authentication","Three distinct failed login records from one source within 60 seconds.","Assign an authentication case. Apply a ten-minute block if the source passes the address policy."],widths,59)
y=row(y,["100112<br/>File transfer","Upload or download with a valid SHA-256 digest.","Assign a file case. Require at least two malicious engine results for the observed hash before blocking."],widths,59)
y=para(y-11, "Wazuh Active Response queues the matched alert. The responder validates its source against policy and applies a timed set entry to TCP 8080 in the protected service's namespace. Read-back from the kernel timestamps confirmation. The dashboard shows country, credential and family counts and links each case to its evidence.")
y=heading(y-12,"Paired experiment")
y=para(y,"For each incident class, three pairs receive equivalent evidence on distinct addresses. Both arms receive endpoint records after a controlled delay. One arm also receives sensor records at onset. A single failure in each arm tests the threshold. A second experiment sets the endpoint delay to zero. All event and response timestamps use the VM clock.")
y=para(y-10,link("compose.yaml","Compose topology")+" &nbsp; / &nbsp; "+link("deploy/wazuh/etc/rules/local_rules.xml","SIEM rules")+" &nbsp; / &nbsp; "+link("soc/benchmark.py","Benchmark implementation"))
finish(y)

y = page(3, "Measured detection and containment", "III   /   DEVELOPMENT AND TESTING OF THE PROOF OF CONCEPT")
y = para(y,"Each row summarizes six positive trials. MTTD is mean onset to first Wazuh alert. MTTR is mean alert to confirmed firewall insertion. End to end is mean onset to confirmation. Times are seconds. The paired benchmark starts at the insertion of synthetic telemetry.")
widths=[100,90,81,69,67,WIDTH-407]
y=row(y-13,["Endpoint delay","Sensor","Verified","MTTD","MTTR","End to end"],widths,26,True)
for result in (MAIN,ZERO):
    for arm in ("baseline","with_sensor"):
        s=result["summary"][arm]
        vals=[f"{result['endpoint_delay_s']:g} s", "Off" if arm=="baseline" else "On",
              f"{s['verified']} / {s['expected']}", f"{s['mttd_s']:.3f}",f"{s['mttr_s']:.3f}",f"{s['start_to_response_s']:.3f}"]
        y=row(y,vals,widths,26)
y=heading(y-13,"Where the time went")
scale=33
for arm,name in (("baseline","Endpoint only"),("with_sensor","With sensor")):
    s=MAIN["summary"][arm]
    label(L,y-12,name,9)
    x=L+98
    for key,color in (("mttd_s",green),("mttr_s",colors.HexColor("#a1ba51"))):
        c.setFillColor(color)
        length=s[key]*scale
        c.rect(x,y-15,length,11,fill=1,stroke=0)
        x+=length
    label(x+7,y-13,f"{s['start_to_response_s']:.3f} s",9)
    y-=23
y=para(y-2,"Eight-second schedule. Dark green measures onset to alert. Light green measures alert to confirmation.",size=9.4,leading=13)
y=heading(y-12,"Three independent checks")
y=para(y,"<b>Detection.</b> Both rules fired. All 24 positive trials across the two experiments reached kernel confirmation. All four control trials were observed without opening cases. Each experiment stores the original UTC timestamps and source of first detection.")
y=para(y-8,f"<b>Enforcement.</b> The witness client ({WITNESS['client']}) received HTTP {WITNESS['before_http']} before the response. A second request timed out after the block. The input chain's drop counter also increased. This verifies an effect on an actual network request.")
y=para(y-8,"<b>Sensor path.</b> A benign text file sent via SFTP generated a real Cowrie SHA-256 event, rule 100112 and an assigned case. The live private source received the policy decision “non-public source”. Fixture reputation stayed scoped to replay.")
y=para(y-12,"Evidence: "+" &nbsp; / &nbsp; ".join(link(path,text) for path,text in [
("evidence/benchmark.json","Eight-second trials"),("evidence/zero-delay.json","Zero-delay trials"),("evidence/firewall-check.json","HTTP witness"),("evidence/sensor-check.json","Sensor check")]))
finish(y)

y = page(4, "Lessons and conclusions", "IV–V   /   DIFFICULTIES, SKILLS AND JUDGMENT")
y=heading(y,"Engineering difficulties")
for title,body in [
    ("Network isolation.", "An internal-only sensor bridge did not expose a working host port in the lab. A dedicated network namespace now accepts loopback SSH traffic and drops new outbound connections. The responder uses another namespace so its firewall acts only on the protected service."),
    ("Repeated and partial records.", "A tailed JSON file can stop halfway through a record, and the same case can receive evidence from both inputs. Byte offsets, event identities, a transactional outbox and a stable case key prevent partial reads and duplicate case creation. Rotation is checked by inode and size."),
    ("Measuring a real response.", "Kernel read-back provides a reproducible stop time. A separate before-and-after HTTP witness checks that the rule changes reachability. Zero-delay replay isolates the contribution of the configured lead time."),
]:
    y=para(y,"<b>"+title+"</b> "+body)-9
y=heading(y-4,"Skills demonstrated")
y=para(y,"The PoC exercises container network isolation, Cowrie schema validation, Wazuh JSON rules and Active Response, Linux timed sets, case assignment and paired measurement. The team can use the blinded drill to document individual reflections after operating the lab together.")
y=heading(y-11,"What the measurements support")
y=para(y,"The sensor arm detected both incident types about eight seconds sooner when it received evidence eight seconds earlier. The measured response after detection was slightly slower in that arm. With simultaneous inputs the detection means matched at the reported precision. The advantage in this experiment comes from visibility before endpoint telemetry arrives.")
y=para(y-8,"The sample is small and batched. Synthetic addresses, a deterministic reputation fixture and a simplified endpoint feed limit generalization. The SFTP test establishes a live ingestion path. A separate authenticated VirusTotal lookup returned HTTP 200 for the empty-file digest. The live worker received HTTP 404 for the local SFTP sample. Public internet exposure and a completed multi-day corpus were outside the measured runs. Future field evaluation needs continuous coverage, real endpoint delays and analyst review of false positives.")
y=heading(y-11,"Implementation and source references")
y=para(y,link("docs/lab.md","Setup, blinded drill and Moodle handoff")+" &nbsp; / &nbsp; "+link("docs/demo.mp4","Recorded demonstration")+" &nbsp; / &nbsp; "+link("tests/test_pipeline.py","Regression checks")+" &nbsp; / &nbsp; "+link("evidence/virustotal-check.json","Live VT check"))
y=para(y-7,link("https://docs.cowrie.org/en/stable/OUTPUT.html","Cowrie event schema")+" &nbsp; / &nbsp; "+link("https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html","Wazuh Active Response")+" &nbsp; / &nbsp; "+link("https://docs.virustotal.com/reference/ip-object","VirusTotal IP objects")+" &nbsp; / &nbsp; "+link("https://docs.virustotal.com/reference/files","VirusTotal file objects"))
finish(y)
c.save()
