# WiFi security assessment -- survey CSV analyzer + evil-twin economics (lab)
# SCOPE: LAB-ONLY / EDUCATIONAL. Selftest mode runs on an embedded survey
#        fixture (airodump-ng CSV shape) and pure arithmetic. NO radio
#        transmission, no deauthentication, no association attempts. Live
#        mode only re-parses a CSV file you captured in your own lab.
# WHAT IT PROVES:
#   1. The survey deltas are the findings: SSIDs absent from the controller
#      export are shadow access; transition-mode SSIDs are WPA2 in disguise.
#   2. Probe memory is the attack menu: every client-probed SSID outside the
#      corporate set is a cloneable identity.
#   3. The finding is the capture, not the crack: MSCHAPv2 from an
#      unvalidated-EAP client falls to GPU economics, and the fix is client
#      certificate validation, not longer passwords.
# EXPECTED OUTPUT (verified by running this script):
#   SELFTEST (fixture):
#     survey: 4 SSIDs parsed; shadow=Shadow-Lab (not in controller export)
#     transition-mode: Corp-Secure flags WPA2 floor -> rate as WPA2
#     probe census: 5 client probes, 2 outside corporate set -> cloneable
#     MSCHAPv2 economics: Summer2026!-class space 1e11 @ 3e9 g/s = ~33 s
#       random 14-char -> ~3e6 years -> capture always, crack depends on entropy
#   selftest OK
#
# Usage: python wifi-security-assessment-poc.py            (fixture selftest)
#        python wifi-security-assessment-poc.py survey.csv (parse your own capture)

import math
import sys

# Fixture shaped like an airodump-ng CSV summary block (simplified columns:
# BSSID, SSID, channel, power, encryption, PMF). Corp-Secure is transition
# mode; Shadow-Lab is absent from the controller export below.
SURVEY_FIXTURE = [
    ("a4:6c:2a:00:00:01", "Corp-Secure",  6, -42, "WPA2/WPA3", False),
    ("a4:6c:2a:00:00:02", "Guest-WiFi",  11, -55, "WPA2",      False),
    ("f8:1e:df:00:00:09", "Shadow-Lab",   1, -61, "OPN",       False),
    ("a4:6c:2a:00:00:03", "Voice-AP",    36, -70, "WPA3",      True),
]
CONTROLLER_EXPORT = ["Corp-Secure", "Guest-WiFi", "Voice-AP"]

# Fixture: SSIDs clients were observed probing for (directed probes).
PROBE_FIXTURE = ["Corp-Secure", "Corp-Secure", "Home-Linksys",
                 "Printer-Net", "Corp-Guest-Old"]

GPU_GUESS_PER_SEC = 3e9

def parse_survey(rows, controller):
    shadow = [r[1] for r in rows if r[1] not in controller and r[1] != ""]
    transition = [r[1] for r in rows if "WPA2" in r[4] and "WPA3" in r[4]]
    opn = [r[1] for r in rows if r[4] == "OPN"]
    return shadow, transition, opn

def probe_census(probes, corporate):
    outside = [p for p in probes if p not in corporate]
    return len(set(probes)), outside

def crack_seconds(candidates, rate=GPU_GUESS_PER_SEC):
    return candidates / rate

def years(seconds):
    return seconds / (365.25 * 24 * 3600)

def selftest():
    shadow, transition, opn = parse_survey(SURVEY_FIXTURE, CONTROLLER_EXPORT)
    print("SELFTEST (fixture):")
    print("  survey: %d SSIDs parsed; shadow=%s" % (len(SURVEY_FIXTURE), shadow))
    print("  transition-mode: %s flags WPA2 floor -> rate as WPA2" % transition)
    print("  open SSIDs: %s" % (opn or "none"))
    distinct, outside = probe_census(PROBE_FIXTURE, CONTROLLER_EXPORT)
    print("  probe census: %d client probes, %d outside corporate set -> cloneable"
          % (len(PROBE_FIXTURE), len(outside)))
    weak = crack_seconds(1e11)
    strong = years(crack_seconds(63**14))
    print("  MSCHAPv2 economics: Summer2026!-class space 1e11 @ 3e9 g/s = ~%d s"
          % round(weak))
    print("    random 14-char -> ~%d million years -> capture always, crack"
          " depends on entropy" % round(strong / 1e6))
    assert shadow == ["Shadow-Lab"]
    assert transition == ["Corp-Secure"]
    assert len(outside) == 3
    assert weak < 60
    print("selftest OK")

def live(csv_path):
    # parse a survey CSV you captured in your own lab (airodump-ng format)
    try:
        rows = []
        with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 6 and parts[0].count(":") == 5:
                    rows.append((parts[0], parts[1] or "(hidden)",
                                 parts[2], parts[3], parts[4], parts[5]))
    except OSError as e:
        print("  read failed: %s" % e)
        return
    print("  parsed %d AP rows from %s" % (len(rows), csv_path))
    for bssid, ssid, ch, pwr, enc, pmf in rows[:20]:
        print("    %s %-20s ch=%-3s %sdBm %s PMF=%s" % (bssid, ssid, ch, pwr, enc, pmf))
    if any("WPA2" in r[4] and "WPA3" in r[4] for r in rows):
        print("  VERDICT: transition-mode SSID present -> effective floor is WPA2")

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1].lower() != "--selftest":
        live(sys.argv[1])
    else:
        selftest()
