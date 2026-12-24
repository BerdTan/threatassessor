# Answer key: 12_microservices

Fill this in from the diagram alone. Do not open the report for this architecture first.

```mermaid
flowchart TB
    Users((Users))
    
    subgraph API_Gateway_Layer
        APIGateway[API Gateway]
    end
    
    subgraph Microservices
        UserService[User Service]
        OrderService[Order Service]
        PaymentService[Payment Service]
        InventoryService[Inventory Service]
    end
    
    subgraph Message_Bus
        MessageQueue[Message Queue]
    end
    
    subgraph Databases
        UserDB[(User DB)]
        OrderDB[(Order DB)]
        PaymentDB[(Payment DB)]
        InventoryDB[(Inventory DB)]
    end
    
    Users --> APIGateway
    APIGateway --> UserService
    APIGateway --> OrderService
    APIGateway --> PaymentService
    UserService --> UserDB
    OrderService --> OrderDB
    OrderService --> MessageQueue
    PaymentService --> PaymentDB
    PaymentService --> MessageQueue
    InventoryService --> InventoryDB
    MessageQueue --> InventoryService
```

## Threats I expect

One row per threat you would be unhappy to see missing. Node names as in the diagram. The technique ID is optional.

| # | Entry point | Target | What goes wrong | Must have or nice to have | Technique (optional) |
|---|---|---|---|---|---|
| 1 | Users | APIGateway | Auth bypass, token abuse, or malformed requests fan out across services. | Must have | T1078 |
| 2 | APIGateway | PaymentService, OrderService | Compromised gateway pivot enables unauthorized transactions or cross-service lateral movement. | Must have |  |
| 3 | MessageQueue | InventoryService | Poisoned or spoofed queue messages corrupt state or cause consumer denial of service. | Nice to have |  |

## Why these conclusions

- Shared choke point: APIGateway sits on multiple user paths, so a compromise there behaves as a pivot-diverge risk rather than an isolated per-route flaw.
- High-value blast radius: PaymentService and OrderService carry direct financial and integrity impact, warranting explicit coverage alongside UserService.
- Async trust boundary: MessageQueue decouples producers (OrderService, PaymentService) from InventoryService, making message integrity and replay/backlog risks practical second-order checks.

## Labelled by

Name:
Date: received 2026-12-24
Had I seen the engine's output for this diagram before? (yes / no / not sure): no

## Diagram check (Claude, written before opening the report; the rows above are unchanged)

- All three rows follow drawn edges.
- No row covers UserService or UserDB, although your second note mentions UserService.
- No row covers reading or changing data in PaymentDB or OrderDB.

## Compared with the report (2026-12-24, Claude's reading, not a script)

| # | Verdict | Evidence |
|---|---|---|
| 1 | Covered | AP-2 to AP-6 go through APIGateway, with T1078. |
| 2 | Covered | AP-2, AP-3 and AP-6. |
| 3 | Covered | Queue poisoning is named (T1565.001). The queue is pathed from OrderService only, not PaymentService. |
