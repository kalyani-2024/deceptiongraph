# DeceptionGraph

An adaptive cyber-deception system for enterprise networks.

Static decoys (fake passwords, fake files, fake servers) are placed once and
then left alone. An attacker who avoids the first one avoids them all.
DeceptionGraph builds a graph model (a digital twin) of the network, works out
how an attacker would move through it, puts decoys where they are most likely
to be tripped, and **moves them while the intrusion is in progress**.

```
Network twin  ->  ATTACK GRAPH  ->  risk + path prediction  ->  DECOY PLACEMENT
                                                                     |
      adaptation  <-  attacker profile  <-  event monitoring  <-  decoy touched
```

Every command, every experiment and its numbers, the real-data evaluation and
the modelling caveats are in [DESIGN.md](DESIGN.md).

## Quick start

Needs Python 3.12 or later.

```bash
git clone https://github.com/milimohan18/deceptiongraph
cd deceptiongraph
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[all]"            # or just ".[dev]" for the core

dgraph serve                       # web interface at http://127.0.0.1:8000/ui/
pytest                             # 467 tests, no services, under a minute
```

**IP address:** `127.0.0.1` (port `8000`). Live demo: http://127.0.0.1:8000/ui/

To open the demo from another computer, start it with
`dgraph serve --host 0.0.0.0`, find the server's IP address (`hostname -I` on
Linux, `ipconfig` on Windows) and open `http://<server IP address>:8000/ui/`.
Use `--port 9000` if port 8000 is busy. No internet access is needed.

The databases are optional: with none configured, the whole system runs in
memory. Extras:

| Extra | Adds | Needed for |
|---|---|---|
| `service` | FastAPI, uvicorn | the web interface and HTTP API |
| `storage` | Neo4j, PostgreSQL, Redis drivers | the optional backends |
| `ml` | scikit-learn | the LANL detector and target ranker |
| `observability` | OpenTelemetry, Prometheus client | traces and metrics |
| `dev` | pytest, httpx | the test suite |
| `all` | everything above | |

## Deploy

```bash
cp .env.example .env               # every setting is optional
docker compose up -d --build       # API + Neo4j + PostgreSQL + Redis
curl localhost:8000/health         # each backend: live / down / not configured
```

- Web interface: `http://localhost:8000/ui/`
- Interactive API documentation: `http://localhost:8000/docs`
- Prometheus metrics: `http://localhost:8000/metrics`

## Web interface

Three numbered tabs follow the argument of the project: place the decoys,
attack the network, then prove it works.

**1 Defend.** Pick a placement strategy and a decoy budget, deploy, and read
the coverage. The headline detection figure is the *worst case* across the
crown jewels, so a card lists each one's coverage and flags any route with no
trap.

![Defend: decoys placed on the campus network, with per-crown-jewel coverage](docs/ui-defend.png)

**2 Attack.** Launch a simulated intrusion (naive, cautious or learning
attacker) and watch it move hop by hop. When a decoy is touched, the system
profiles the attacker, works out their kill-chain stage, and moves the decoys
one hop ahead of them. "What just happened" explains each step in plain words.

![Attack: the attacker is caught after two hops while the decoys move ahead of them](docs/ui-attack.png)

**3 Evaluate.** Run the same simulated attacks against every strategy and
compare detection rates with 95% margins of error, plus a one-line verdict on
whether the best strategy really beats random placement.

![Evaluate: adaptive catches 54% of attacks against 27% for random](docs/ui-evaluate.png)

For presenting: **Guide me** starts a 13-step tour of the screen, every figure
has an (i) tip in plain language, **Method & limits** answers the obvious
questions, and a light theme suits projectors.

## Command line

```bash
dgraph paths      data/networks/enterprise.yaml      # how an attacker gets in
dgraph risk       data/networks/enterprise.yaml      # what is most at risk
dgraph deceive    data/networks/enterprise.yaml -b 3 # where to put decoys
dgraph simulate   data/networks/campus.yaml -n 10    # watch the loop respond
dgraph experiment data/networks/campus.yaml -t 1000  # measure the strategies
dgraph adversary  data/networks/campus.yaml          # naive vs cautious vs learning
dgraph import nmap scan.xml -z zones.yaml -o net.yaml   # twin from a real scan
dgraph lanl ...                                      # LANL dataset + ML models
```

The full list, with sample output, is in [DESIGN.md](DESIGN.md#use).

## Using it as a library

```python
from deceptiongraph import SecurityFacade, SecurityMediator, Event, EventType

security = SecurityFacade("data/networks/enterprise.yaml")

analysis = security.analyse_network()
print(analysis.most_dangerous_path.describe())

deployment = security.deploy_deception(budget=3)
for line in deployment.recommendations():
    print(line)

# Go live: route events through the mediator and let the posture adapt.
mediator = SecurityMediator(
    security.repository, deception=security.deception, deployment=deployment
)
asset = deployment.assets[1]
reaction = mediator.handle(
    Event(type=EventType.DECOY_AUTHENTICATED, host_id=asset.host_id,
          actor_id="apt-1", token=asset.marker.token)
)
print(reaction.describe())
```

A decoy being touched prints as:

```
DECEPTION TRIGGERED
  DECOY_TOUCHED on app-02: attacker accessed data-01-replica
  Attacker stage: LATERAL_MOVEMENT
  Sophistication: LOW
  Objective: data-01
  Likely next target: app-01
  Incident INC-0004 [HIGH]
  Adapted: +1 decoys on app-02; retired 1 burned
```

## How it works

```
 network definition (YAML / nmap scan / CMDB export / LANL logs)
              |  AssetDiscovery
              v
        NetworkModel  ->  GraphBuilder  ->  property graph (NetworkX or Neo4j)
              |
              v
  +----------------------------------+
  |  ATTACK GRAPH                    |
  |   perimeter entry, exploits,     |
  |   credential reuse, sessions     |
  +----------------------------------+
         |                    |
   RiskEngine           PathPredictor
         |                    |
         v                    v
   Placement strategy  ->  Decoy factories  ->  deployed decoys
   (random / risk / centrality / attack-path / ml)
              |
        decoy touched
              v
   EventBus  ->  SecurityMediator: profile -> adapt -> incident
```

**The most likely path is a shortest path.** Each attack step has a success
probability; its edge cost is `-log(p)`, so the shortest weighted path *is* the
most likely route, found without enumerating every route.

**Every decoy is three parts:** a lure (the bait), a sensor (what fires when
it is touched) and a canary token (so an alert traces back to this decoy on
this host). Decoys imitate the attacker's predicted next move: a fake database
password on the app server is believable because that relationship exists.

**The attacker's stage changes the deception.** Each kill-chain stage is a
state object with its own posture:

| Stage | Extra decoys | Preferred decoys | Focus |
|---|---|---|---|
| RECONNAISSANCE | 0 | fake servers | perimeter |
| INITIAL_ACCESS | +1 | fake passwords, fake files | foothold |
| DISCOVERY | +2 | fake servers, fake passwords | one hop ahead |
| LATERAL_MOVEMENT | +2 | fake passwords, fake servers | one hop ahead |
| COLLECTION | +3 | fake files, fake servers | crown jewel |
| EXFILTRATION | +3 | fake files | crown jewel |

**A burned decoy is replaced, not abandoned.** The attacker who tripped it
knows that host is watched; the next one does not, so the position is
refilled with a different kind of decoy.

## Design patterns, and where they live

| Pattern | Role | Module |
|---|---|---|
| Strategy | interchangeable placement algorithms (random, risk, centrality, attack-path, ml) and attacker models | `deception/placement.py`, `ml/targets.py`, `runtime/adversary.py` |
| Abstract Factory | one family per decoy kind: credential, network, document (lure + sensor + marker) | `deception/factory.py` |
| Composite | organisation -> department -> subnet -> host; `calculate_risk()` at every level | `domain/composite.py` |
| State | kill-chain stages, each with its own deception posture | `runtime/states.py` |
| Observer | a decoy trigger fans out to profiler, incidents, risk and adaptation | `runtime/events.py` |
| Mediator | owns the order of the response: profile, then adapt, then incident | `runtime/mediator.py` |
| Facade | three methods over eight subsystems | `facade.py` |
| Repository | NetworkX or Neo4j behind one interface | `graph/repository.py`, `storage/` |
| Adapter | LANL logs, nmap XML and CMDB CSV in; raw logons out as mediator events | `datasets/`, `discovery/`, `ml/sensor.py` |

## Results

**Simulation** (`campus.yaml`, 16 hosts, 3 decoys, 1,000 trials, every strategy
facing the same attacks):

| Strategy | Detection | ±95% | Hops to detect | Decoys used |
|---|---|---|---|---|
| **adaptive** | **0.52** | 0.03 | 1.61 | 5 |
| attack-path | 0.37 | 0.03 | **1.43** | 3 |
| risk | 0.37 | 0.03 | 2.27 | 3 |
| centrality | 0.24 | 0.03 | 2.29 | 3 |
| random *(baseline)* | 0.21 | 0.03 | 1.73 | 3 |

Adaptation catches about **2.4 times** as many attackers as random placement,
for two extra decoys on average. Centrality is no better than random, and that
is reported as a negative result.

**Against smarter attackers** (600 trials): detection falls, but the ranking
holds and adaptive keeps the most.

| Strategy | Naive | Cautious | Learning |
|---|---|---|---|
| **adaptive** | **0.53** | **0.48** | **0.23** |
| random | 0.21 | 0.18 | 0.06 |

**On real attack data** (the public [LANL dataset](https://csr.lanl.gov/data/cyber1/):
58 days of logs from Los Alamos National Laboratory with a labelled red team;
trained on the first half of the attack, tested on the second):

| Measure | Result |
|---|---|
| ML detector, at 0.01% false alarms | catches **70%** of red-team logons (rule baseline: 22%) |
| ML decoy placement, 5 decoys | decoy in the attacker's path by their **3rd logon, ~20 minutes** (random: ~32 hours) |
| Detector false alarms | about 855 a day out of 1.8 million normal logons, which is why it is paired with decoys |

The sensitivity analysis (each judgement-call probability varied from 0.5x to
1.5x), the larger generated networks (50-400 hosts) and every caveat are in
[DESIGN.md](DESIGN.md). Every number is in [`results/`](results/) as the JSON
the command wrote, with the command that reproduces it.

## HTTP API

`/docs` has the OpenAPI reference.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | liveness, and whether each backend is live |
| GET | `/network` `/analysis` | discovery summary; attack graph and risk |
| GET | `/paths/{host}` `/predict/{host}` | routes in; predicted movement |
| POST | `/deception/deploy` | place decoys |
| GET | `/deception` `/deception/compare` | current posture; strategy comparison |
| POST | `/events` | report an observation (e.g. a canary token fired) and get the response |
| GET | `/status` `/incidents` `/timeline` | live defensive state |
| POST | `/experiments` | run the Monte Carlo experiment |
| GET | `/history/*` | the PostgreSQL record |
| GET | `/ui/` | the web interface |

```bash
curl -X POST localhost:8000/events -H 'content-type: application/json' \
  -d '{"type":"DECOY_AUTHENTICATED","actor_id":"apt-1","token":"credential-a1b2c3d4"}'
```

## Configuration

All via environment; see [.env.example](.env.example). Every setting is
optional.

| Variable | Default | Meaning |
|---|---|---|
| `DG_NETWORK` | `data/networks/enterprise.yaml` | network loaded at start-up |
| `DG_STRATEGY` / `DG_BUDGET` | `attack-path` / `3` | default placement |
| `DG_NEO4J_URI` | *(empty)* | Neo4j graph store; empty means in-memory NetworkX |
| `DG_DATABASE_URL` | *(empty)* | PostgreSQL record of sessions, decoys, events, incidents |
| `DG_REDIS_URL` | *(empty)* | Redis cache for analyses |
| `DG_ML_TARGET_MODEL` | *(empty)* | trained target ranker for the `ml` strategy |
| `DG_OTEL_EXPORTER` | `none` | traces: `none`, `console` or `otlp` |
| `DG_NETWORK_DIRS` | *(empty)* | extra folders of network files for the web interface |

## Layout

```
src/deceptiongraph/
  domain/        entities, enums, the infrastructure Composite
  graph/         asset discovery, network model, graph builder, repository, generator
  analysis/      attack graph engine, risk engine, path predictor
  deception/     decoy assets, factories, placement strategies, coverage
  runtime/       events, attacker states, profiler, incidents, adaptation,
                 mediator, attack simulator, attacker models, telemetry
  experiments/   Monte Carlo harness, metrics, attacker comparison, sensitivity
  storage/       Neo4j, PostgreSQL and Redis adapters (all optional)
  datasets/      LANL adapter: streaming parser, features, twin builder
  ml/            detector, target ranker + `ml` strategy, sensor, evaluation
  discovery/     nmap XML and CMDB CSV importers
  api/           FastAPI service; api/static/ is the web interface
  agent/         MCP-style tools for LLM agents
  cli/           the dgraph command
  facade.py      SecurityFacade
data/networks/   enterprise.yaml (5 hosts), campus.yaml (16 hosts)
results/         the JSON behind every reported number
docs/            PlantUML diagrams and screenshots
tests/           467 unit tests; tests/integration/ 16 against live servers
```

## Design notes

**Report the worst case.** Detection on the Defend tab is the crown-jewel route
an attacker is most likely to get through uncaught, not the average. An
attacker picks the weakest route.

**Random is always the baseline.** A strategy that cannot beat random
placement is not shown to work, and a win inside the 95% margin of error is
reported as "no real difference", never as a win.

**The simulated attacker is an upper bound.** The default naive attacker never
notices a decoy; the cautious and learning attackers give the lower figures.

**Tested on real data, not deployed.** The LANL evaluation measures whether the
red team reached a host with a decoy (LANL had no real decoys), and it covers
one red team. Everything runs offline or in a lab.
