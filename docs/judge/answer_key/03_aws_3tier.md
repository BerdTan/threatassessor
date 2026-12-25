# Answer key: 03_aws_3tier

Fill this in from the diagram alone. Do not open the report for this architecture first.

```mermaid
flowchart TB
    subgraph Internet_Zone
        Internet((Internet Users))
    end

    subgraph AWS_Cloud[AWS Cloud]
        subgraph Public_Subnet[Public Subnet]
            ALB[Application Load Balancer]
        end

        subgraph Private_Subnet_App[Private Subnet - App Tier]
            App1[App Server 1]
            App2[App Server 2]
        end

        subgraph Private_Subnet_DB[Private Subnet - Database Tier]
            RDS[(RDS Database)]
        end
    end

    Internet --> ALB
    ALB --> App1
    ALB --> App2
    App1 --> RDS
    App2 --> RDS
```

## Threats I expect

One row per threat you would be unhappy to see missing. Node names as in the diagram. The technique ID is optional.

| # | Entry point | Target | What goes wrong | Must have or nice to have | Technique (optional) |
|---|---|---|---|---|---|
| 1 | Internet | ALB | Public-facing web/API exploitation or volumetric exhaustion reaches backend tiers. | Must have | T1190 |
| 2 | ALB | App1, App2 | Shared-ingress pivot or application flaw allows lateral execution and IAM role abuse toward data. | Must have | T1078 |
| 3 | App1, App2 | RDS | Compromised app credentials or SQL injection exposes, alters, or encrypts database records. | Must have |  |

## Why these conclusions

- Edge exposure first: Internet → ALB is the only drawn ingress, so initial access and availability risks anchor there.
- Pivot and implicit cloud risk: Both app servers sit behind one ALB and share a path to RDS, creating a single-tier fan-out and implicit execution-role/IAM abuse risk even though IAM nodes are not drawn.
- Crown-jewel impact: RDS concentrates confidentiality, integrity, and ransomware/extortion impact.

## Labelled by

Name:
Date: received 2026-12-24
Had I seen the engine's output for this diagram before? (yes / no / not sure): no

## Diagram check (Claude, written before opening the report; the rows above are unchanged)

- All three rows follow drawn edges.
- IAM roles (row 2) are implied, not drawn, as your note says.
- Row 1 holds two threats. T1190 covers exploitation, not volumetric exhaustion (T1498 or T1499).
- T1078 (Valid Accounts) covers the role abuse in row 2, not the application flaw.

## Compared with the report (2026-12-24, Claude's reading, not a script)

| # | Verdict | Evidence |
|---|---|---|
| 1 | Covered | Internet to ALB is on AP-1 with T1190. The denial-of-service IDs sit on RDS, not ALB. |
| 2 | Partly | App1 only. App2 appears in none of the report documents. IAM role abuse is not mentioned. |
| 3 | Partly | App1 to RDS only. SQL injection is not named. |
