# Project: Network Cartographer
## Role: Principal Systems Architect, Network Research Engineer & Technical Lead

I want you to act as a principal systems architect and technical research lead. Your task is to produce a comprehensive, technically rigorous, realistic implementation plan for a project called **Network Cartographer**.

Do not start implementing the application. Do not generate source code yet. First, understand the problem, evaluate its feasibility, research the technical and mathematical requirements, make architectural decisions, and produce a detailed development blueprint.

I will be the developer building this project. You are helping me plan and guide its development.

---

# 1. Project Vision

Network Cartographer is a network intelligence, observation, analysis, and topology reconstruction platform.

The central idea is:

I connect my laptop to an unfamiliar Wi-Fi network as an ordinary user, without router administrator credentials or specialized networking hardware.

The application should collect all network information legitimately observable from my device, identify visible devices and services, analyse network behaviour, inspect communication patterns, investigate upstream infrastructure where possible, and construct an evidence-based representation of the network.

It should then use graph theory, probability, statistical inference, network tomography, and other mathematical techniques to estimate aspects of the network that cannot be directly observed.

The long-term objective is to build a platform that can answer questions such as:

- What devices can I observe on this network?
- What are their likely roles?
- Which devices appear to communicate?
- What services are exposed?
- What can I establish about the network gateway, DNS infrastructure, and upstream routing?
- What logical network structure can be reconstructed from available evidence?
- Which relationships are directly observed, and which are inferred?
- How reliable are those inferences?
- What can be learned from network behaviour over time?
- Which network components appear important to connectivity?
- What might happen if a particular observable component becomes unavailable?
- Which additional measurements would provide the most useful information?

This is not intended to be a basic IP scanner or a simple network monitoring dashboard.

The challenge is to build a system that combines network observation, mathematical modelling, graph analysis, inference, experimentation, and visualization.

However, the application must never pretend that inaccessible information is known. Its estimates must be transparent, explainable, and accompanied by confidence and evidence.

---

# 2. Initial Constraints and Environment

Assume the following development environment:

- Operating system: Windows 11.
- Processor: AMD Ryzen 5 7235HS.
- RAM: 24 GB.
- GPU: NVIDIA RTX 3050 with 4 GB VRAM.
- Network access: Ordinary Wi-Fi connection.
- No router administrator credentials.
- No dedicated network adapters or specialized hardware.
- No paid AI API keys.
- I have a Claude subscription, but not a Claude API subscription.

The project must not depend on paid AI APIs, cloud AI services, or external LLMs.

It should primarily operate locally.

External public information sources may be used when useful, such as IP geolocation, ASN information, DNS information, and public routing data. These must be optional integrations rather than mandatory dependencies.

The first target is a local web application.

**Android is a future phase, not part of the initial implementation.**

First build, validate, and stabilize the complete web application and its core algorithms. Only after that should we plan and implement an Android client and its independent network observation capabilities.

Design the underlying data models and backend interfaces to support multiple observation platforms in the future, but do not spend the initial development effort building Android functionality.

---

# 3. Fundamental Technical Limitations

Before proposing architecture, thoroughly analyse what an ordinary Wi-Fi client can and cannot observe.

This is one of the most important requirements.

The application must distinguish three categories:

### A. Observed

Information directly collected from operating-system APIs, network interfaces, permitted discovery operations, packet metadata, DNS observations, routing information, or measurements.

### B. Inferred

Information estimated using statistical methods, graph models, probabilistic inference, correlations, or other mathematical techniques.

### C. Unknown

Information that cannot be established reliably with the available observations.

Examples of important limitations:

- An ordinary Wi-Fi client cannot automatically observe all other clients' unicast traffic.
- Encrypted traffic generally prevents application payload inspection.
- ARP and neighbour tables do not necessarily reveal every device on the network.
- Client isolation, VLANs, firewalls, and access-point configurations can prevent device discovery.
- Traceroute may not reveal every intermediate router.
- Physical switch connections and hidden infrastructure may be inaccessible.
- Public IP geolocation is approximate.
- MAC addresses can be randomized.
- Device fingerprinting is probabilistic.
- Network topology cannot be uniquely reconstructed when multiple possible topologies explain the same observations.

Do not propose techniques that assume access to information the application cannot obtain.

Do not suggest bypassing access controls, breaking encryption, credential attacks, or unauthorized network access.

Passive observation should be the default. Active discovery must be optional and restricted to networks where the user has authorization.

For every proposed capability, explain:

1. What information it needs.
2. How that information can be collected.
3. Whether collection is passive or active.
4. What permissions are required.
5. What operating-system limitations apply.
6. What confidence can reasonably be assigned.
7. What the application must display when evidence is insufficient.

---

# 4. Functional Modules

Evaluate each module for feasibility, mathematical depth, dependencies, and implementation complexity.

Do not blindly implement every feature. Recommend priorities and identify features that should be postponed or excluded.

## Module 1: Network Observation Agent

Build a local agent responsible for observing the network environment.

Potential capabilities:

- Detect active network interfaces.
- Identify Wi-Fi connection information.
- Obtain local IP address and subnet.
- Identify default gateway.
- Identify configured DNS servers.
- Read routing tables.
- Read ARP and neighbour tables.
- Monitor interface changes.
- Detect network disconnections and reconnections.
- Record network configuration changes.
- Collect permitted connection metadata.
- Perform optional packet capture where supported and authorized.

The agent should support Windows initially.

Evaluate suitable Windows APIs and libraries rather than relying entirely on shell commands.

Investigate packet capture options, including Npcap and Rust-compatible libraries, while explaining installation and permission requirements.

The observation agent should be modular so that Android can eventually provide observations through a different platform-specific implementation.

## Module 2: Device Discovery

Discover devices that are visible from the current network position.

Potential methods:

- ARP and neighbour table inspection.
- ICMP probing.
- TCP connection probing.
- DNS-based observations.
- Passive broadcast and multicast observations.
- Other legitimate local network discovery mechanisms.

Store:

- IP address.
- MAC address, if available.
- Vendor/OUI information, if available.
- First observed timestamp.
- Last observed timestamp.
- Discovery method.
- Observation history.
- Confidence and provenance.

Do not assume that every discovered IP represents a unique physical device.

Account for DHCP changes, MAC randomization, duplicate observations, and incomplete visibility.

## Module 3: Device Identification and Fingerprinting

Attempt to estimate device characteristics and roles.

Potential classifications:

- Laptop.
- Desktop.
- Mobile phone.
- Tablet.
- Printer.
- Router.
- Server.
- IoT device.
- Unknown device.

Potential evidence:

- MAC OUI.
- DHCP metadata, where available.
- TCP/IP behaviour.
- Exposed service information.
- Service banners, where authorized.
- DNS patterns.
- Protocol behaviour.
- Observed communication characteristics.

Use probabilistic classification.

Do not present uncertain OS or device identification as fact.

Explain which fingerprinting techniques are realistically available without privileged access.

## Module 4: Traffic Intelligence

Analyse traffic that is actually observable from the local machine.

Potential metrics:

- Protocol distribution.
- DNS requests.
- Destination IPs.
- Connection frequency.
- Connection duration.
- Packet sizes.
- Traffic volume.
- Latency.
- TCP connection behaviour.
- Network availability.
- Time-based traffic patterns.

Prioritize metadata over payload collection.

The default application should not store private application payloads.

Explain the difference between:

- Traffic generated by the local device.
- Broadcast and multicast traffic visible to the device.
- Traffic belonging to other clients that is not visible.

Do not imply that ordinary packet capture allows monitoring every device on a Wi-Fi network.

## Module 5: Network Infrastructure Intelligence

Investigate infrastructure visible beyond the local network.

Potential capabilities:

- Default gateway analysis.
- DNS infrastructure analysis.
- Traceroute.
- Public IP discovery.
- ASN identification.
- ISP identification.
- Public routing information.
- Approximate network distance estimation.
- Latency measurements.
- External endpoint analysis.

Explain the limitations of each source.

Separate local network infrastructure from upstream public infrastructure.

Do not confuse an IP route with a physical network connection.

## Module 6: Graph Intelligence Engine

Represent the collected network evidence using graph structures.

Investigate:

- Breadth-first search.
- Depth-first search.
- Dijkstra's algorithm.
- Connected components.
- Degree centrality.
- Betweenness centrality.
- Closeness centrality.
- Eigenvector centrality.
- Articulation points.
- Bridges.
- Graph diameter.
- Community detection.
- Graph clustering.
- Temporal graph analysis.

Define exactly what different node and edge types represent.

For example:

- Device nodes.
- Interface nodes.
- Gateway nodes.
- DNS server nodes.
- External endpoint nodes.
- Logical communication edges.
- Routing relationships.
- Shared subnet relationships.
- Inferred relationships.

Do not combine fundamentally different relationship types into one generic edge.

Recommend which graph algorithms should be implemented manually for learning and research, and which should use established libraries.

## Module 7: Topology Reconstruction and Inference

This is one of the central research components.

The application should attempt to reconstruct plausible network structures from incomplete observations.

Investigate techniques such as:

- Bayesian inference.
- Probabilistic graph models.
- Link prediction.
- Graph completion.
- Network tomography.
- Statistical estimation.
- Latency correlation.
- Graph sampling.
- Constraint-based reconstruction.
- Uncertainty quantification.
- Active measurement selection.

The system should produce candidate topology models rather than inventing a single definitive topology.

For every inferred relationship, preserve:

- Supporting evidence.
- Inference method.
- Confidence score.
- Alternative explanations.
- Timestamp.
- Model or algorithm version.

Investigate whether different topology hypotheses can explain the same observed data.

Explain how the system should represent ambiguity.

## Module 8: Network Behaviour and Anomaly Detection

Analyse network behaviour over time.

Potential capabilities:

- Latency trends.
- Packet loss.
- DNS response behaviour.
- Device availability.
- Traffic frequency.
- Connection failures.
- Changes in network structure.
- Unusual traffic patterns.
- Device appearance and disappearance.
- Sudden changes in observed network behaviour.

Investigate suitable statistical and time-series techniques.

Avoid unnecessary deep learning.

Prefer explainable statistical models when they are sufficient.

## Module 9: Network Reliability and Resilience

Analyse the logical network model for potential weaknesses.

Potential capabilities:

- Identify graph articulation points.
- Identify bridges.
- Identify important nodes.
- Estimate connectivity resilience.
- Identify potential bottlenecks.
- Simulate hypothetical node failures.
- Simulate hypothetical edge failures.
- Analyse connectivity changes.
- Estimate failure propagation.

Clearly distinguish mathematical simulations from verified real-world failure behaviour.

Do not claim that an inferred topology accurately represents physical failure dependencies.

## Module 10: Historical Network Intelligence

Maintain historical observations across network sessions.

Potential capabilities:

- Network snapshots.
- Device appearance history.
- Device disappearance history.
- Configuration changes.
- Changes in observed relationships.
- Changes in inferred topology.
- Latency history.
- Traffic trends.
- Comparison between network sessions.
- Algorithm version tracking.

The system should support comparisons between observations collected at different times.

Preserve original observations rather than overwriting them with newer interpretations.

---

# 5. Mathematical Research Requirements

Mathematics must be central to the research and analytical capabilities.

I want to work with meaningful mathematical problems, not simply import libraries and display graphs.

Investigate the mathematical foundations required for:

### Graph Theory
- Graph representations.
- Directed and undirected graphs.
- Weighted graphs.
- Connectivity.
- Centrality.
- Community detection.
- Graph sampling.
- Temporal graphs.
- Graph completion.

### Linear Algebra
- Adjacency matrices.
- Laplacian matrices.
- Eigenvalues and eigenvectors.
- Spectral graph theory.
- Matrix factorization.
- Sparse matrices.

### Probability and Statistics
- Probability distributions.
- Bayesian inference.
- Maximum likelihood estimation.
- Confidence intervals.
- Hypothesis testing.
- Statistical estimation.
- Probabilistic classification.

### Information Theory
- Shannon entropy.
- Conditional entropy.
- Mutual information.
- Information gain.
- Uncertainty reduction.

### Optimization
- Objective functions.
- Constrained optimization.
- Numerical optimization.
- Parameter estimation.
- Multi-objective optimization.

### Network Tomography and Inverse Problems
- Inferring hidden structures from indirect observations.
- Identifiability.
- Underdetermined systems.
- Measurement noise.
- Missing observations.
- Model ambiguity.

### Reliability Theory
- Connectivity reliability.
- Failure probability.
- Redundancy.
- Resilience metrics.
- Failure simulations.

### Time-Series Analysis
- Trend analysis.
- Change-point detection.
- Moving averages.
- Anomaly detection.
- Temporal correlations.

For each mathematical area, explain:

1. Why it is needed.
2. Which project modules use it.
3. The actual mathematical problem being solved.
4. Suitable algorithms.
5. What I should learn before implementation.
6. How to validate the mathematical results.

Do not include mathematics merely to make the project appear sophisticated.

---

# 6. Synthetic Network Research Environment

This is a critical requirement.

Since the actual physical topology of an unfamiliar network is often inaccessible, we need a way to test reconstruction algorithms against known ground truth.

Design a synthetic network generator.

It should generate networks using models such as:

- Erdős–Rényi random graphs.
- Barabási–Albert scale-free graphs.
- Watts–Strogatz small-world graphs.
- Stochastic block models.

Allow configuration of:

- Number of nodes.
- Number of edges.
- Network density.
- Community structure.
- Degree distribution.
- Missing observations.
- Measurement noise.
- Network segmentation.
- Random failures.
- Partial visibility.
- Incomplete routing information.

The research environment should:

1. Generate a network with known ground truth.
2. Simulate what an ordinary client could observe.
3. Hide information that would not realistically be accessible.
4. Introduce measurement noise.
5. Apply reconstruction algorithms.
6. Compare reconstructed results with ground truth.
7. Measure reconstruction quality.
8. Compare different algorithms.
9. Store experimental results.

Use appropriate evaluation metrics:

- Precision.
- Recall.
- F1 score.
- False positive rate.
- False negative rate.
- Confidence calibration.
- Reconstruction error.
- Robustness to missing data.
- Performance under different visibility conditions.

Investigate whether additional metrics are needed.

Most importantly, do not evaluate a reconstruction algorithm only on clean, fully observable synthetic networks. Simulate realistic limitations.

---

# 7. Technology Stack — Make a Defensible Decision

Evaluate the technology stack against the actual project requirements.

My current preferred direction is:

## Primary systems language: Rust

Rust should be considered the primary production language.

Potential responsibilities:

- Network observation agent.
- Network discovery.
- Packet metadata processing.
- Graph construction.
- Graph algorithms.
- Computationally intensive analysis.
- Backend API.
- Local application services.

Investigate:

- Tokio for asynchronous execution.
- Axum for HTTP APIs.
- petgraph for graph structures and algorithms.
- Rayon for parallel computation.
- nalgebra and ndarray for numerical operations.
- serde for serialization.
- Suitable Rust networking and packet capture libraries.

Do not assume every listed library is necessary. Evaluate alternatives and recommend a minimal, maintainable set.

Explain Windows compatibility and any limitations.

## Research and experimentation: Python

Python should be used as an optional mathematical research and experimentation environment.

It is not automatically a mandatory production runtime dependency.

Potential responsibilities:

- Numerical experiments.
- Statistical analysis.
- Bayesian modelling.
- Synthetic network experiments.
- Algorithm comparisons.
- Mathematical validation.
- Benchmarking.
- Data visualization during research.

Potential libraries:

- NumPy.
- SciPy.
- NetworkX.
- pandas.
- scikit-learn.
- PyMC, if Bayesian modelling justifies it.

Explain why Python is useful even when Rust is the primary application language.

Establish a clear boundary between Python research tools and the production application.

Prefer versioned datasets and reproducible experiments over introducing a permanently running Python microservice without a demonstrated need.

If a Python service eventually becomes necessary, explain the reason and define the interface.

## Frontend: React + TypeScript

Evaluate:

- React.
- TypeScript.
- Vite.
- Cytoscape.js for network visualization.

The frontend should provide:

- Interactive network graph.
- Device details.
- Evidence inspection.
- Inference confidence.
- Traffic analysis.
- Historical comparisons.
- Network session management.
- Analysis results.
- Network topology exploration.

The interface should allow users to distinguish observed information from inferred information.

## Database: PostgreSQL

Use PostgreSQL as the primary persistence layer.

Investigate:

- Relational data modelling.
- JSONB for flexible observation metadata.
- Indexing.
- Time-based queries.
- Historical snapshots.
- Evidence provenance.
- Efficient graph-related data storage.

Do not introduce Neo4j unless you can justify why PostgreSQL is insufficient.

Do not introduce Redis unless a specific requirement justifies it.

## Architecture

Prefer a modular monolith initially.

Do not introduce microservices, Kubernetes, distributed infrastructure, or unnecessary infrastructure complexity.

The application should run locally with a manageable development setup.

Consider whether Tauri would provide meaningful benefits later, but do not make a desktop shell mandatory for the first release.

**Important:** Treat the proposed stack as a starting hypothesis, not an unquestionable decision. Evaluate it critically and explain any recommended changes.

---

# 8. Architecture and Data Modelling

Design an architecture that separates:

1. Platform-specific observation.
2. Observation normalization.
3. Evidence storage.
4. Device and service identification.
5. Graph construction.
6. Mathematical inference.
7. Behaviour analysis.
8. Historical analysis.
9. API services.
10. Frontend visualization.

The architecture must preserve the distinction between raw evidence and derived conclusions.

Design a detailed database model.

At minimum, investigate entities such as:

- Network sessions.
- Network interfaces.
- Network configurations.
- Observations.
- Evidence records.
- Devices.
- Device identities.
- Device profiles.
- Services.
- Traffic metadata.
- Graph nodes.
- Graph edges.
- Edge evidence.
- Inference results.
- Confidence values.
- Analysis runs.
- Algorithm versions.
- Historical snapshots.
- Synthetic experiments.
- Experiment ground truth.

For each entity, define:

- Purpose.
- Important fields.
- Relationships.
- Indexing requirements.
- Retention considerations.

Preserve immutable raw observations.

Derived information should be reproducible from stored evidence and versioned algorithms wherever practical.

Explain how uncertain device identities and changing IP/MAC addresses should be handled without accidentally merging unrelated devices.

---

# 9. API Design

Design the local backend API.

Include endpoints for:

- Network sessions.
- Starting and stopping observation.
- Network configuration.
- Device discovery.
- Device details.
- Service information.
- Traffic statistics.
- Graph retrieval.
- Topology inference.
- Network analysis.
- Reliability analysis.
- Historical comparisons.
- Synthetic network experiments.
- System status.

Define request and response structures conceptually.

Include appropriate HTTP status codes and error handling.

Investigate whether WebSockets or Server-Sent Events are better for real-time updates.

Do not generate implementation code at this stage.

---

# 10. Frontend Experience

Design the major application screens and workflows.

Potential sections:

### Dashboard
- Current network session.
- Connection status.
- Visible devices.
- Key network metrics.
- Recent changes.

### Network Map
- Interactive graph.
- Different node types.
- Different edge types.
- Observed versus inferred relationships.
- Confidence visualization.
- Evidence inspection.

### Device Explorer
- Device identity.
- Addresses.
- Vendor information.
- Classification.
- Services.
- Historical observations.

### Traffic Intelligence
- Protocol distribution.
- DNS observations.
- Destination statistics.
- Traffic trends.
- Latency.

### Topology Intelligence
- Candidate topology models.
- Inferred relationships.
- Supporting evidence.
- Confidence and uncertainty.
- Alternative hypotheses.

### Reliability Analysis
- Important graph nodes.
- Articulation points.
- Bridges.
- Simulated failures.
- Connectivity changes.

### Research Lab
- Synthetic network generation.
- Ground-truth visualization.
- Reconstruction experiments.
- Algorithm comparisons.
- Evaluation metrics.

### Historical Analysis
- Session history.
- Snapshot comparison.
- Changes over time.

Recommend an interface that prioritizes clarity and analytical usefulness rather than unnecessary visual effects.

---

# 11. Security, Privacy, and Responsible Operation

The application should:

- Operate within the permissions of the local user.
- Require authorization for active discovery.
- Make passive observation the default.
- Avoid credential collection.
- Avoid unauthorized access attempts.
- Avoid encryption bypass.
- Avoid collecting application payloads by default.
- Store only necessary metadata.
- Protect locally stored information.
- Clearly communicate capture permissions.
- Allow observation sessions to be stopped.
- Maintain evidence provenance.
- Make external data lookups optional.

Explain Windows permission requirements, firewall considerations, packet capture setup, and safe operating modes.

---

# 12. Testing and Validation Strategy

Create a detailed test strategy.

Include:

### Unit Testing
- Network parsing.
- Address calculations.
- Graph algorithms.
- Statistical functions.
- Inference algorithms.
- Confidence calculations.

### Integration Testing
- Observation agent.
- Backend APIs.
- Database.
- Frontend data flow.

### Synthetic Testing
- Known ground-truth topologies.
- Missing edges.
- Noisy observations.
- Partial visibility.
- Network segmentation.

### Real-World Testing
- Home Wi-Fi.
- Different routers.
- Networks with client isolation.
- Networks with multiple visible devices.
- Networks with restricted discovery.
- Different Windows network configurations.

### Performance Testing
- Increasing node counts.
- Increasing edge counts.
- Large observation histories.
- Graph algorithm execution time.
- Memory usage.
- Frontend graph rendering.

Define measurable acceptance criteria for each major phase.

---

# 13. Development Roadmap

Produce a phased roadmap.

The first release must be a functional web application, not merely a research prototype.

Suggested development stages:

**Phase 1 — Technical foundations**
- Repository structure.
- Rust environment.
- Python research environment.
- React frontend.
- PostgreSQL.
- Basic local application startup.

**Phase 2 — Network observation**
- Interface detection.
- IP configuration.
- Gateway and DNS.
- Routing information.
- Neighbour tables.
- Network session management.

**Phase 3 — Device discovery**
- Visible device discovery.
- Device records.
- Identity management.
- Observation history.

**Phase 4 — Graph engine**
- Graph data model.
- Graph algorithms.
- Interactive visualization.
- Evidence-backed relationships.

**Phase 5 — Traffic intelligence**
- Local traffic metadata.
- DNS observations.
- Protocol statistics.
- Time-series storage.

**Phase 6 — Infrastructure intelligence**
- Traceroute.
- Public IP.
- ASN and ISP.
- Upstream analysis.

**Phase 7 — Mathematical inference**
- Topology hypotheses.
- Link prediction.
- Bayesian inference.
- Confidence and uncertainty.

**Phase 8 — Synthetic research environment**
- Ground-truth generation.
- Partial observation simulation.
- Reconstruction evaluation.
- Algorithm benchmarking.

**Phase 9 — Behaviour and reliability**
- Anomaly detection.
- Historical analysis.
- Resilience metrics.
- Failure simulation.

**Phase 10 — Stabilization**
- Security review.
- Performance optimization.
- Testing.
- Documentation.
- Usability improvements.

You may reorder, split, combine, or revise these phases if there is a better technical sequence.

For each phase, provide:

- Objectives.
- Features.
- Dependencies.
- Detailed implementation tasks.
- Expected outputs.
- Testing requirements.
- Acceptance criteria.
- Estimated effort.
- Technical risks.

Use realistic estimates for one developer, not an imaginary large engineering team.

Do not give overly optimistic timelines.

---

# 14. Repository Structure

Propose a maintainable monorepo structure.

It should accommodate:

- Rust application and observation agent.
- Rust graph and analysis modules.
- React frontend.
- Python research environment.
- Database migrations.
- Documentation.
- Tests.
- Synthetic network generator.
- Benchmark datasets.
- Configuration.

Explain the responsibilities of each major directory.

Avoid creating a complicated structure before it is necessary.

---

# 15. Android — Future Extension Only

Android must not be part of the initial implementation.

However, identify architectural decisions that will make a future Android client possible.

Consider:

- Platform-independent observation schemas.
- Shared backend APIs.
- Device identity and evidence models.
- Android network permissions.
- Android restrictions on packet capture.
- Wi-Fi information availability.
- Background execution limitations.
- Native Kotlin observation agent versus Rust integration.

Explain which components can be reused and which must be implemented independently.

Do not design Android screens or include Android implementation tasks in the initial web development roadmap.

The Android project should only begin after the web application and core algorithms are validated.

---

# 16. Required Deliverables

Your response must contain the following sections:

1. Executive summary.
2. Feasibility assessment.
3. Realistic capabilities and hard limitations.
4. Recommended technology stack with justification.
5. High-level system architecture.
6. Detailed module breakdown.
7. Mathematical foundations and learning roadmap.
8. Synthetic network research environment.
9. Topology reconstruction research plan.
10. Database schema.
11. API design.
12. Frontend structure and workflows.
13. Windows networking implementation considerations.
14. Security and privacy model.
15. Testing and benchmarking strategy.
16. Repository structure.
17. Detailed phased implementation roadmap.
18. Time and complexity estimates.
19. Major technical risks and mitigations.
20. Future Android compatibility strategy.
21. Recommended MVP scope.
22. Explicit list of features to postpone or reject.

Use diagrams where they genuinely clarify architecture or data flow. Tables are encouraged for technical comparisons.

For important technology decisions, compare alternatives and explain the trade-offs.

---

# 17. Rules You Must Follow

1. Do not write application code yet.
2. Do not assume that every proposed feature is technically possible.
3. Do not invent access to network information that an ordinary client cannot obtain.
4. Clearly separate observed, inferred, and unknown information.
5. Do not present inferred physical connections as verified physical links.
6. Do not use AI or LLMs merely because they are fashionable.
7. Do not require paid APIs.
8. Do not introduce unnecessary microservices or infrastructure.
9. Do not assume Python must run as part of the production application.
10. Treat Rust as the primary production language unless your evaluation identifies a compelling reason otherwise.
11. Treat Python as a research and experimentation environment unless a concrete production requirement justifies more.
12. Do not use MongoDB simply because it is familiar; evaluate the database against the actual data model.
13. Prioritize mathematical correctness and experimental validation over visual features.
14. Explain the limitations of every inference technique.
15. Include measurable acceptance criteria.
16. Do not pretend that synthetic network experiments prove real-world topology reconstruction works.
17. Prefer a smaller, validated system over an enormous collection of unreliable features.
18. Do not begin implementation until the complete plan has been reviewed.

# Final Objective

I want to build something technically substantial: a network intelligence platform that combines systems programming, networking, graph theory, statistics, mathematical inference, and practical software engineering.

The interesting problem is not simply discovering devices. It is understanding how much of an unfamiliar network can realistically be reconstructed from incomplete observations, how reliable those conclusions are, and how the system can intelligently decide what to observe next.

Be critical. Challenge assumptions. Identify impossible requirements. Recommend a practical path.

I would rather receive a technically honest plan with clear limitations than an impressive-looking architecture that cannot actually be built.