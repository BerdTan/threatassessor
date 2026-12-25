# Answer key: 06_azure_hub_spoke (held out)

Fill this in from the diagram alone. Do not open the report for this architecture first. No fix has been fitted to this one.

```mermaid
flowchart TB
    Internet((Internet))

    subgraph Azure_Cloud[Azure Cloud]
        subgraph Hub_VNet[Hub VNet]
            Firewall[Azure Firewall]
            VPN[VPN Gateway]
        end

        subgraph Spoke1[Spoke VNet 1 - Production]
            App1[Web App 1]
        end

        subgraph Spoke2[Spoke VNet 2 - Development]
            App2[Dev App]
        end

        subgraph Spoke3[Spoke VNet 3 - Database]
            SQL[(Azure SQL)]
        end
    end

    Internet --> Firewall
    Firewall --> App1
    Firewall --> App2
    App1 --> SQL
    App2 --> SQL
    VPN ---|Remote Access| Firewall
```

## Threats I expect

One row per threat you would be unhappy to see missing. Node names as in the diagram. The technique ID is optional.

| # | Entry point | Target | What goes wrong | Must have or nice to have | Technique (optional) |
|---|---|---|---|---|---|
| 1 | Internet | Firewall | Unfiltered public requests or volumetric floods pass through or exhaust edge inspection. | Must have | Initial Access |
| 2 | Firewall | App1, App2 | Weak egress/east-west rules or app flaws let traffic pivot from prod or dev into shared paths. | Must have | Lateral Movement |
| 3 | App1, App2 | SQL | Stolen credentials or query flaws expose, modify, or lock database records. | Must have | Collection |
| 4 | VPN | Firewall | Compromised remote credentials or gateway bugs bypass edge checks into internal spokes. | Nice to have | Valid Accounts |

## Why these conclusions

- Edge ingress hits Firewall, and VPN sits on a side remote-access link; both are control points where weak rules or stolen credentials matter.
- App2 sits in a dev spoke yet shares a SQL path with App1, so non-prod drift is a real blast-radius check.
- SQL is isolated in its own spoke, so confidentiality, integrity, and availability hits there carry top weight.

## Labelled by

Name:
Date: received 2026-12-24
Had I seen the engine's output for this diagram before? (yes / no / not sure): no

## Diagram check (Claude, written before looking at any report for this architecture; the rows above are unchanged)

- All four rows follow drawn links.
- The technique column holds tactic names, not technique IDs.
- Row 2: no link is drawn between App1 and App2; they meet only at SQL and Firewall.


## Compared with a fresh engine run (2026-12-24, fixes applied, Claude's reading)

| # | Verdict | Evidence |
|---|---|---|
| 1 | Partly | Internet to Firewall is on AP-2 with T1190. No flooding technique on Internet or Firewall. |
| 2 | Partly | App1 only. App2 is in no path. |
| 3 | Partly | App1 to SQL only, with the injection check line. |
| 4 | Missed | VPN is in no path: the parser read `VPN ---|Remote Access| Firewall` as a link to a component called "|Remote". |

The run produced 2 paths.
