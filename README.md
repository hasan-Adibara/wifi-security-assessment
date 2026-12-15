# WiFi Security Assessment: the attacker is in the parking lot, and your perimeter assumes wired

Wireless assessment is the test type where the threat model inverts: the attacker is in the parking lot or the lobby, and every perimeter control the client paid for assumes a wired position. After years of onsite engagements across enterprise campuses, telco central offices, and retail estates, my position is that the infrastructure tells you less than the clients do -- the decisive findings are usually about the devices trying to connect, not the access points serving them.

## Probe memory: a mental model

Every wireless client carries what I call probe memory: the running list of networks it has ever joined, some of which it broadcasts into the open air looking for a reunion. Direct probe requests leak remembered SSIDs in cleartext to anyone in radio range, and each leaked name is an identity to clone -- an evil twin does not need to know your network; your devices announce which networks to impersonate. The model does real work in three places. It explains why decommissioned SSIDs are a liability years after removal: the devices still remember, still probe, and still associate to whoever answers -- on one retail estate the day's highest-value capture came from a payment terminal probing an SSID the controller had killed a year earlier. It explains why the probe census is the assessment's most underrated artifact: the census is the menu an attacker orders from. And it gives the defender a concrete target: the remembered-SSID list is the asset to manage -- profiles pushed centrally, dead networks deleted from the fleet, no SSID ever "temporarily" added to executive laptops. Wireless security, in this frame, is memory hygiene on ten thousand devices.

## Survey discipline: measure before you test

Every assessment starts with a passive survey, and the quality bar is higher than walking the building with a laptop. Map every SSID per channel with signal strength, log GPS-tagged traces so coverage maps and bleed analysis are reproducible, and reconcile what you observe against the WLAN controller's own export. The deltas are the findings. SSIDs the controller does not know are shadow access: someone's travel router plugged into a conference room switch (I once found a full unmanaged mesh installed by a facilities team at a telco operations center), or a lab AP bridging a test VLAN into production. SSIDs that bleed where they should not are the second class, and severity scales with what the SSID grants: guest bleed into the parking lot is noise; corporate EAP bleed adjacent to a smoking area is an evil-twin staging ground the attacker did not have to build.

## The device census

```bash
airodump-ng wlan0mon --write survey --output-format pcap,csv -gpsd
# per-SSID: BSSID set, channel, encryption, PMF state, RSSI at perimeter points
```

The survey also captures the client-device census -- which laptops, phones, and IoT devices are probing for which networks -- because that census determines what an evil twin will harvest the moment it powers on. The controller's inventory is a claim, the radio spectrum is the fact, and the delta is the unmanaged attack surface.

## Enterprise EAP: the certificate validation question

The corporate SSID assessment lives or dies on one client-side property: whether devices validate the RADIUS server certificate. Corporate laptops configured for PEAP/MSCHAPv2 with certificate validation disabled, or with no trusted CA pinned, will hand domain credentials to any access point broadcasting the right SSID, and deploying that access point is trivial -- hostapd on a battery-powered device in the lobby at higher transmit power than the real APs. The test is controlled: deploy the evil twin in an agreed window on an isolated segment, capture the MSCHAPv2 exchange from a test client, then demonstrate the offline cracking economics:

```bash
# hostapd.conf essentials for the controlled evil-twin test
ssid=Corp-Secure
channel=6
wpa=2
wpa_key_mgmt=WPA-EAP
ieee8021x=1
eap_server=1
eap_user_file=/etc/hostapd/eap_users   # accepts any identity, logs the MSCHAPv2 exchange
```

The finding is never "the evil twin worked" -- it is the client posture that made it inevitable, and the fix is endpoint policy (trusted server names and pinned CA in the Wi-Fi profile, distributed by GPO or MDM) rather than any radio-layer control. WPA3-Enterprise tightens the handshake but does not change this: the EAP exchange still depends on the client trusting the authenticator, and misconfigured clients fail identically under SAE or not. In enterprise wireless the access point is not the trust anchor -- the client's local validation policy is, and that policy is invisible in infrastructure-side reviews.

## The operator decision path

Wireless work forks early, and the forks are where the discipline lives. Fork one: attack the infrastructure or the clients? The tempting option is infrastructure -- WPA3 downgrades, PMF gaps, controller CVEs -- because that is where scans produce tidy output. Wrong turn, and the most common one: in every enterprise assessment I have run, the credential-harvest primitive lived in client posture (unvalidated EAP), not the radio layer, and infrastructure findings rate as hygiene while the client finding rates as critical. The right order is survey, census, then client-posture test. Fork two: evil twin design. Tempting option: clone the production SSID and let whatever associates, associate. Wrong turn on a live estate, because real employees' devices associate too, and every captured corporate credential from a real user turns your controlled test into a credential-handling incident with HR in the room. The right design is the isolated segment, the agreed window, the disclosed test client as the intended victim, and containment that refuses or alerts on real associations. Fork three: after the capture, crack live or extrapolate? Tempting option: run the full crack to show a password in a screenshot. Wrong turn more often than not -- if the crack fails, the client reads "crack failed" as "evil twin harmless," which is backwards: the capture succeeded, the password was simply strong. The right move is presenting the capture as the finding and the crack math as the exposure extrapolation.

## The arithmetic of the handshake

The numbers in wireless are concrete enough to settle arguments. Capture economics: an evil twin is $30 to $80 of single-board computer plus a battery, running at higher transmit power than the real APs from the lobby; a device that fails to validate the RADIUS certificate hands over an MSCHAPv2 exchange of about 200 bytes on association. Cracking economics: hashcat against NETNTLMv1-class captures runs at billions of guesses per second on modern GPUs because the underlying transforms are DES-era; an MSCHAPv2 response from a `Summer2026!`-class test password -- a 10^11-candidate space -- falls at roughly 3 x 10^9 guesses per second in 30 to 60 seconds. Against a genuinely random 14-character password, the same rig faces about 3 million years -- which is why the finding is stated as "capture always, crack depends on entropy," and why the remediation is certificate validation: it removes the capture rather than lengthening the crack. Range arithmetic sets the physical threat model: my survey records RSSI at the perimeter points because "reachable from outside" is a number, not an adjective. And the census numbers clients never expect: a typical 500-device campus broadcasts probe memory for 10 to 40 distinct SSIDs beyond the corporate ones -- every one a cloneable identity.

## WPA3 and the downgrade reality

WPA3's SAE handshake was supposed to end offline dictionary attacks against the personal-network case, and the Dragonblood research (2019) showed the first generation was not the finish line. The practical assessment question is transition mode: WPA2/WPA3 mixed SSIDs accept WPA2 associations, which means the network's effective security is the WPA2 floor, and a captured WPA2 handshake from the same SSID is crackable exactly as before -- `aircrack-ng` against the four-way handshake, hashcat `-m 22000` for the modern format. Where clients enforce WPA3-only with PMF required, the personal-network crack path narrows -- but the enterprise case still funnels into the EAP question above. My survey records per-SSID: security mode, PMF state, transition-mode presence, and the oldest client association observed. The report states the effective security floor, not the advertised mode, because a WPA3-labeled SSID in transition mode is WPA2 with better marketing.

## Guest networks and the segmentation honesty test

Guest wireless is usually assessed as a convenience service and rarely as the segmentation claim it actually is. The tests that matter: does the guest network actually isolate clients (AP isolation present, or can a guest host reach other guests and anything else the VLAN touches), does guest traffic egress separately or share the corporate VLAN, and can a guest reach internal ranges at all -- the classic finding being a guest VLAN whose firewall policy was written to allow "everything to the proxy" and accidentally includes server ranges. I also test the captive portal itself, because it is an internet-reachable web application with a login form and a habit of running on old firmware: injection, portal bypass via MAC spoofing once any client authenticates, and the shared guest password that has not rotated since the venue opened. The structural recommendation is nearly always the same and nearly always resisted: guest traffic should be treated as untrusted internet at the edge, with its own egress, its own rate limits, and no more reach than a home connection.

## Opsec and cost accounting

Wireless is the one discipline where the operator's physical presence is itself an artifact, and the accounting starts there. Passive survey: zero wireless artifact, but a person with antennas in a parking structure is visually conspicuous -- the mitigation is boring clothing, pre-agreed access, and reception aware someone is measuring. The evil twin is the loud step and the accounting has three ledgers at once: RF (a cloned SSID is visible to their rogue detection the moment it transmits -- that is the point of the agreed window), credential (any real user captured becomes evidence requiring handling discipline and immediate disclosure), and physical (a discovered device nobody can name becomes a security incident). My containment rules: isolated segment with no upstream route, unknown-MAC associations refused after the capture goal is met, transmit power at the minimum that reaches the test position, and a hard time box. The loudest step overall is deliberate deauthentication -- it dissociates real users and is legally gray in several jurisdictions -- so I avoid it where passive association or a test client suffices.

## Failure modes: how the assessment misreads the air

The first failure is monitor mode itself: chipset drivers, channel hopping, and DFS channels silently drop frames, and the survey undercounts SSIDs that never appeared on the channels the adapter actually visited -- the wrong recovery is accepting the first pass, the right one is a second sweep with dwell times checked against the controller's channel plan. The evil-twin failure is the flattering one: nothing associates, and the operator reports "clients validate certificates, estate secure" -- when the truth may be that the twin lost the signal contest to the real APs, or the test client's profile was cached and it roamed back. The recovery is proving the twin won the association contest for the test client, not declaring client security from a silent radio. The capture failure is the credential-handling trap in reverse: the twin captures a real employee's exchange despite containment, and the operator files it as a test artifact -- that is a data-handling mistake with HR consequences; the right action is immediate disclosure and destruction. The survey failure that recurs at scale: trusting the controller's rogue list as the shadow-AP inventory, when the controller only sees what its sensors see. And the reporting failure: rating transition-mode WPA3 as WPA3. Every one of these failures shares a shape -- the tool reported something, and the operator accepted it without asking what the tool could not see.

## The findings triage that keeps the report honest

Wireless assessments generate long lists; severity lives in reachability and client posture, and this is the mapping I apply:
| Finding | Evidence artifact | Reachability condition | Rating logic |
|---|---|---|---|
| EAP without server validation | client profile export + evil-twin capture | anyone within radio range | critical -- credential harvest primitive |
| Transition-mode WPA3 SSID | survey table | same as WPA2 | rate as WPA2 floor |
| Corporate SSID bleed at perimeter | GPS-tagged RSSI map | evil twin needs no building access | high where EAP weak |
| Guest-to-internal reach | probe output from guest host | one unauthenticated join | high, segmentation |
| Captive portal injection | payload echo proof | anyone at the portal | medium unless it gates the VLAN |

Read structurally, four of five rows are about the client or the segment, not the radio -- wireless is a door, and the door's rating depends on what it opens onto.

## Rogue detection and what monitoring actually sees

The final layer is detection: does the client's wireless stack notice the things this assessment did? Rogue AP detection on the controller depends on sensors (dedicated or APs in monitor mode) placed where the attacker would be -- lobbies, smoking areas, parking structures -- and the controller export usually shows the sensor coverage gaps directly. Client-side telemetry matters more: an endpoint that associates to an unexpected BSSID or fails EAP validation repeatedly is generating the exact event that catches an evil twin, and almost nobody collects it. Concretely: Windows WLAN-AutoConfig event 8003 (association) and 11001-class failure telemetry can be forwarded centrally; MDM platforms expose Wi-Fi profile compliance; the controller exposes rogue-classification and containment events. My closing recommendation set: enforce certificate-validated EAP profiles centrally, run WPA3-only where the fleet allows, put monitoring sensors where evil twins are deployable, and alert on endpoint association anomalies. Everything else is secondary to whether the endpoint will refuse a stranger's access point.

## The dialectic: the strongest wireless defense, argued honestly

The strongest wireless posture I have assessed: WPA3-Only with PMF required on every corporate SSID; EAP-TLS with client certificates, so the credential at risk is a private key, not a password; RADIUS server names and pinned CAs enforced by MDM; 802.1X on every wired port too; rogue sensors placed where an attacker would stand. An evil twin broadcasting the corporate SSID collects nothing -- the client refuses any authenticator whose certificate does not match -- and the probe census leaks no domain SSIDs because profiles are centrally pruned. I have lost arguments against estates built this way. The bypass evolution runs at the edges the design does not own. First, the personal-device boundary: BYOD kit whose profiles were never provisioned still carries probe memory and unvalidated EAP -- one contractor laptop re-arms the attack for a fleet that did everything right. Second, the IoT layer: the payment terminal with a PSK buried in firmware connects to whatever answers. Third, the physical bypass: where radio refuses, the attacker moves to the wired edge, and I have reached more corporate networks through a lobby switch port than through any SSID. Where the defense genuinely holds: the credential-harvest primitive dies, and validated EAP turns the evil twin from a capture device into a target enumeration device. What it never holds: the unmanaged device that remembers the network.

## End-to-end trace: one MSCHAPv2 exchange, from probe to capture

One artifact: a single corporate laptop's authentication to an evil twin.

1. Memory. The laptop wakes in the lobby and broadcasts a direct probe for "Corp-Secure" -- the SSID it joined at three offices. Transition: a private preference becomes a public beacon.
2. Answer. The evil twin, hostapd at higher transmit power, replies. Transition: the attacker becomes a candidate in the roaming decision.
3. Roaming decision. The supplicant scores the twin on signal and cached profile match, and the twin wins. Transition: the first success is a contest the client runs against itself.
4. Association. Association completes; the AP advertises WPA-EAP. Transition: the link is established with an attacker-controlled authenticator.
5. EAP exchange. PEAP starts; the profile never pinned a CA, so the twin's self-signed certificate is accepted silently. Transition: the validation failure the whole finding rests on.
6. Credential release. MSCHAPv2: challenge, NTLM-derived response. Transition: a domain password's verifiable equivalent now exists outside the corporate edge.
7. Aftermath. The exchange is saved; the crack economics apply at leisure. Transition: a radio event becomes an identity exposure with no expiry.

Steps 2 and 5 are the transitions the defender can control: radio dominance is beaten by client policy, silent certificate acceptance by one MDM profile field.

## Actor tiers: three budgets, one parking lot

Script kiddie: clones the strongest SSID in range at full power and grabs whatever associates, real employees included. Telemetry: rogue detection fires if sensors exist, and every captured real user is a legal problem the attacker never considered.

Organized intrusion set: runs the census first -- weeks of passive probing from a rented office -- then clones the SSID a target device probes for, transmit power tuned to win only that association. Telemetry: one 8003 association event on one endpoint, which nobody aggregates.

Advanced / resourced actor: may never transmit at all. The passive census is the deliverable, and physical compromise of a wall jack outperforms radio.

## Detection engineering: one rule, honest false positives

```yaml
title: Client association to unapproved BSSID on corporate SSID
id: e59b2f07-8c14-4d3a-9b26-70c8e4a1d5f2
status: experimental
logsource:
  category: host
  product: windows
  service: wlan-aconfig
detection:
  selection:
    EventID: 8003
    Interface.corp_ssid: 'Corp-Secure'
  filter_bssids:
    BSSID|startswith:
      - 'a4:6c:2a'
      - 'f8:1e:df'
  condition: selection and not filter_bssids
tags:
  - attack.t1557
```

False-positive budget: legitimate roaming means the BSSID allowlist must track the controller's inventory, and list lag produces events from newly installed APs. The endpoint is the only sensor at the association point, so I accept the lag.

## What I would hunt next

First, the 6 GHz band: newer clients prefer it where older sensors do not listen, relocating the monitoring problem. Second, probe-based geolocation: probe memory maps a person's movements without any association at all. Third, WPA3-Enterprise PMF behavior under downgrade pressure in mixed-mode estates. Fourth, captive-portal SSO: portals increasingly delegate to identity providers, making the portal an OAuth client with redirect_uri handling.

## Proof of concept

`v5-poc/wifi-security-assessment-poc.py` is the survey analyzer plus the crack arithmetic: parse an airodump CSV, diff it against the controller export, flag transition-mode SSIDs, count probe-memory outside the corporate set, and price the MSCHAPv2 capture:

```python
weak = crack_seconds(1e11)   # Summer2026!-class: ~33 s at 3e9 guesses/s
```

On the embedded fixture it reports the shadow SSID, the WPA2 floor behind the WPA3 label, three cloneable probe identities, and the economics behind "capture always, crack depends on entropy." Live mode only parses a CSV captured in your own lab.

## The lab

`v5-lab/wifi-security-assessment-lab.yml` is a comment-only VM recipe: a survey bench and a hostapd evil twin for a test identity, where one supplicant with a pinned CA refuses the twin and one without accepts.

## Devices never forget

One thing that recurs on nearly every onsite engagement: the probe census always contains more than the client expects -- employee devices probing for home SSIDs, wireless printers still probing a network from a previous office, unmanaged hotspot names matching vendor defaults. The clients remember your network; the devices never got the memo.

**The line I will sign: wireless security is not about the network you broadcast -- it is about whether your endpoints can tell your access point from mine.**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### Where it breaks at scale
WPA2/WPA3 certification status is the entry ticket; the senior surface is *the unmanaged radio estate* — the IoT cameras and printers on WPA2-PSK shared with the vendor, the rogue AP the business unit bought, the guest network whose isolation is a promise. At scale the assessment is a spectrum-management exercise: characterize every BSS, classify each against policy, and test the isolation promises empirically from the client side.

### The advanced variant
Three lines past the survey: *enterprise-auth attacks done safely* (evil-twin credential capture against EAP networks requires ROE precision — test with your own credentials and lab APs, prove the capture rate, and never harvest real users), *WPA3's transitional reality* (the downgrade and dragonblood-era residual behaviors on mixed-mode SSIDs), and *the guest-isolation proof* (from the guest SSID, reach everything the isolation was supposed to prevent — printers, management interfaces, the IoT segment that shares the SSID's bridge). The advanced deliverable maps radio reachability into the same attack-path graph as the wired network.

### The hand-off
The captured-credential payoff pairs with `smb-relay-notes` and `network-device-credential-hygiene`; the empirical-isolation method matches `network-segmentation-review`; physical-position considerations connect to `redteam-operational-notes` (on-site OPSEC).
