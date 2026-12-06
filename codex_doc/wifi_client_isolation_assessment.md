# Wi-Fi Client Isolation Gap Assessment

## Purpose and scope

This document describes how to assess whether a Wi-Fi deployment enforces its intended client-isolation boundaries. It is for the network owner, administrator, or an authorized assessor. The assessment identifies weak controls and missing evidence without attempting to intercept another user's traffic.

AirSnitch research showed that client isolation depends on coordinated behavior across Wi-Fi encryption, access-point forwarding, switching, and IP routing. A setting named “client isolation” alone does not prove that every layer enforces the intended boundary. The findings are implementation-dependent; evaluate the exact AP, gateway, switch, firmware, and configuration in scope.

Primary references:

- AirSnitch research, NDSS 2026: https://www.ndss-symposium.org/ndss-paper/airsnitch-demystifying-and-breaking-client-isolation-in-wi-fi-networks/
- Cisco review and recommendations: https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/225587-review-and-recommendations-for.html
- Arista advisory and indicators: https://www.arista.com/en/support/advisories-notices/security-advisory/24108-security-advisory-0141

## Assessment outcomes

For each tested boundary, record one of:

- **Pass:** the intended restriction is enforced and supporting logs or configuration evidence were collected.
- **Fail:** a controlled test demonstrated communication that policy says must be blocked, or configuration evidence shows a missing required control.
- **Unknown:** the behavior could not be verified with available access, equipment, or telemetry.

Do not interpret “not observed” as “blocked.” Record the vantage point, test time, source devices, destination devices, AP/BSSID, VLAN, and the evidence used for every result.

## Procedure

### 1. Establish authorization and scope

Record the owner, written authorization, maintenance window, network segments, SSIDs, APs, gateways, switches, and test devices. Exclude third-party clients and production devices that are not explicitly approved. Use two or more assessor-controlled clients for behavioral checks.

Set conservative limits: no credential testing, service exploitation, payload collection, traffic redirection, or tests against devices outside the agreed scope. Define a stop condition with the network operator before testing.

### 2. Inventory the deployment

Collect model, hardware revision, firmware, controller version, and configuration for each in-scope AP and gateway. Record whether client isolation is enabled per SSID, per client, or per BSSID, and whether multiple SSIDs share a bridge, VLAN, gateway, or AP dataplane.

Document the intended policy as a matrix. Example:

| Source | Destination | Expected result |
|---|---|---|
| Guest client A | Guest client B, same AP | Block |
| Guest client A | Guest client B, different AP | Block |
| Guest client | Staff client | Block |
| Guest client | Approved gateway services | Allow only listed services |
| Staff client | Approved local services | Allow according to policy |

### 3. Trace enforcement across layers

For each policy row, identify the enforcement point and evidence at each layer:

- **Wi-Fi association and encryption:** authentication mode, per-client keying, group-key behavior, management-frame protection, and AP association records.
- **AP forwarding:** intra-BSSID and inter-BSSID forwarding rules; bridge behavior; client isolation scope.
- **Switching:** VLAN membership, MAC learning, port-security limits, MAC move events, and AP uplink protections.
- **Routing:** gateway ACLs, same-subnet hairpin behavior, inter-VLAN rules, and source-address validation.

A missing configuration export or inaccessible layer is an **Unknown**, not a pass.

### 4. Review source-validation and segmentation controls

Where supported and appropriate, review whether the deployment uses:

- DHCP snooping and trusted DHCP-server ports.
- Dynamic ARP Inspection based on valid bindings.
- IP Source Guard or equivalent source validation.
- Port security and monitoring for unexpected MAC moves.
- VLAN or router ACLs that deny prohibited client-to-client forwarding, including traffic that would otherwise hairpin through a gateway.
- Separate trust domains for guest, staff, and infrastructure devices.

Confirm that these controls match the platform’s current vendor guidance; names and behavior vary by vendor and release.

### 5. Run controlled boundary checks in a lab or approved window

Use only assessor-controlled clients and benign connectivity checks. Test the policy matrix across same-AP, different-AP, same-VLAN, and cross-VLAN cases that exist in scope. Verify that explicitly permitted gateway services remain available.

Observe results from both endpoints and from approved AP, switch, and gateway telemetry. Do not use traffic redirection or interception to test a boundary. A successful connection where policy requires blocking is sufficient to mark that boundary as failed.

### 6. Verify monitoring coverage

Confirm that the management system can retain and surface relevant events, including:

- The same client identity appearing simultaneously at unexpected locations.
- Rapid or repeated MAC-to-port/AP changes.
- Duplicate IP or conflicting address-to-client bindings.
- Unexpected client-to-client forwarding across a configured isolation boundary.
- Unusual broadcast or multicast propagation between restricted segments.
- Wireless management events that the vendor identifies as security-relevant.

Generate only vendor-supported test events or benign duplicate-identity simulations in an isolated lab. Confirm event delivery to the controller or SIEM, timestamp accuracy, alert ownership, and response workflow. Absence of an alert in an unmonitored or unconfigured environment is not evidence of detection capability.

### 7. Record findings and retest

For every failed or unknown check, record the affected models and firmware, exact policy boundary, evidence, operational impact, vendor recommendation, owner, and due date. Apply vendor-supported firmware or configuration changes through the normal change process. Repeat the same benign checks and verify both enforcement and telemetry after the change.

## Design guidance for Network Cartographer

Network Cartographer should not infer complete traffic visibility from local packet capture. It should support explicit, administrator-approved evidence sources such as:

- Local Npcap capture, with its observed interface and visibility limits.
- PCAP/PCAPNG supplied by an authorized AP, gateway, or mirror-port capture.
- Flow exports and AP/controller client telemetry where available.
- Configuration and event-log imports for isolation posture assessment.

Each record should preserve source, collection time, scope, and epistemic status. A missing source should be shown as **Unknown**. Mirrored packet data still does not reveal encrypted application payloads such as HTTPS/TLS content.

## Risk note

A failed isolation boundary can expose traffic metadata or permit unauthorized communication between clients. Impact depends on the network, protocols, endpoint protections, and encryption in use. Treat findings as security-sensitive, minimize retained packet data, restrict access to evidence, and follow the owner's incident and disclosure process.
