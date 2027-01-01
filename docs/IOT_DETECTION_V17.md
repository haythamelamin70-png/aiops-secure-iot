# Version 1.7 — end-to-end Internet of Things detection

## Inputs

1. Existing signed sensor telemetry and authenticated device registration.
2. Rejected unknown device IDs, invalid credentials, bad signatures and replay attempts
   remain the evidence from the authentication gateway.
3. New opt-in passive IPv4 LAN gateway: listens for existing multicast DNS (mDNS) and
   Simple Service Discovery Protocol (SSDP) advertisements on an authorised private
   subnet. No active scans, service connections, URL fetching or traffic payload upload.
4. Each advertisement yields a keyed pseudonym (address, not hardware identity),
   protocol and coarse service hint. No raw LAN address or payload is transmitted.
   Addresses may change with DHCP; shared addresses and spoofed announcements mean
   hints do not establish device identity. Key rotation changes the pseudonyms.
5. Gateway sends authenticated signed batches (maximum 32 hints) or an empty
   heartbeat via HTTPS. A heartbeat only proves a report was received, not full LAN coverage.

## Processing and outputs

The existing backend authenticates the gateway, validates an allowlisted payload and
rejects non-gateway credentials, quarantined gateways, replay and tampered requests.
The new iot_observations table deduplicates by gateway, pseudonym and protocol, tracks
sightings/first/last seen and review status, limits storage to 256 records per gateway,
and drops records unseen for 30 days. Only admins may mark a hint reviewed/dismissed.
Review is not registration, identity verification, containment or credential issuance.

The private visual tracker, IoT detection panel, Claude assistant, adaptive agent
plan, saved incident-report intelligence and local MCP aggregate tool now include
discovery context. No model receives raw fingerprints, locations or payloads. A
passive hint alone does not raise a compromise claim or trigger quarantine. Missing
gateway coverage means unknown, not a clean network. The public dashboard is unchanged.

## Attach a real LAN gateway after deployment

- Run the collector on a Windows/Linux machine attached to a LAN you own or are
  explicitly authorised to monitor; the OCI VM does not see multicast on your home LAN.
- An administrator provisions a distinct device ID (e.g. LAN-GATEWAY-01) with
  device_type `discovery_gateway` using the existing authenticated registration endpoint
  `POST /api/v1/devices/register`. Store the issued API key/signing secret securely;
  do not paste them into chat, screenshots, command-line arguments or GitHub.
- From the repository root, after installing Python and requests:

  ```powershell
  python simulator/passive_discovery.py --url https://144-21-56-22.sslip.io --gateway-id LAN-GATEWAY-01 --interface YOUR_LOCAL_IPV4 --network YOUR_AUTHORISED_SUBNET --authorised --watch
  ```

  Substitute your actual local interface/subnet, not the example or the server's
  public IP. The script securely prompts for gateway credentials or reads
  DISCOVERY_API_KEY and DISCOVERY_SIGNING_SECRET from the process environment.
  It listens 15 seconds, submits a small batch and waits 15 seconds. Stop with Ctrl+C.
  Some networks suppress multicast, or another application occupies the ports; the
  collector reports listener availability, does not probe around such restrictions.
- Review results in the private dashboard's **IoT detection** panel. No live discovery
  will occur without a configured collector. Registered sensor monitoring continues
  without it.

## Verification

CI checks protocol classification, anonymous rejection, gateway-only signing,
replay, tamper, invalid input, deduplication, bounded capacity, heartbeat and review.
Real multicast reception and OCI connectivity require a controlled authorised LAN test.
