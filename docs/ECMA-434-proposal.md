# Third-party components: a proposed countermeasure for ECMA-434

*Proposal from the nlip-depsguard project (NDSS SafeOSE '27 hackathon entry) for ECMA-434, "Security profiles for Natural Language Interaction Protocol (NLIP)", 1st edition, December 2025. Ecma TC 56 has not reviewed it.*

## In short

ECMA-434 lists what an NLIP agent should be deployed with: authentication, authorization, audit, throttling, and countermeasures against prompt injection and information leakage. It does not say anything about the software an agent fetches and runs on someone's behalf. In the text of the 1st edition the words *supply*, *dependency*, *component*, *install*, *third-party*, *open-source*, *SBOM* and *bill of materials* do not occur, and *package* occurs once, in a template line of Annex A about the agent's own updates ("Update Method: [e.g., GitHub releases, npm/pip package updates]").

A coding agent that runs `pip install X` is the plainest case. X may not exist because the model invented it, it may be a known-malicious package, or it may pull in a vulnerable dependency two levels down. Nothing in the standard asks anyone to check before the install happens.

We propose one new entry, **7.3.4 Third-Party Component Vetting** (alternative placement: Profile 2, as 7.2.8). Section 3 gives its text, section 5 the assertions a conformance test can check, and section 6 what the entry does not cover.

## 1. What ECMA-434 already says, and how this entry relates to it

| Clause | Text | Relation to the proposed entry |
|---|---|---|
| 7.3.2 Runtime Agent Behaviour Controls | "NLIP agents should be deployed with security countermeasures to limit, monitor, and validate agent behaviour during execution." | The closest existing hook. Fetching and running third-party code is agent behaviour. The proposed entry says what to validate for that one kind of behaviour, and requires it before the behaviour happens. |
| 7.3.1 Prevention of Prompt Injection (including Indirect Prompt Injection) | "NLIP agents should be deployed with countermeasures to detect or filter out potentially malicious contents which the agent may use to construct prompts to AI models. The untrusted contents can come from, for example, human users, other agents, tools, datasets, or external services." | An injected instruction ("run `pip install X`") is one way an install gets triggered. 7.3.1 is about stopping the injection. The proposed entry limits what a successful injection can obtain. The files inside a package are also untrusted content from an external service. |
| 7.2.2 Runtime & Behaviour: NLIP Client Authorization | "NLIP agents should authorize NLIP clients for their requests before security-sensitive and privacy-sensitive actions are taken and resources are accessed or returned. Examples of the agents' actions include invocation of specific tools, external services or AI models." | Installing software is such an action. Authorization asks whether this client may ask. Vetting asks whether the thing asked for is safe to fetch. Both are needed and neither replaces the other. |
| 7.2.3 Runtime & Behaviour: Privilege Misuse Prevention | "NLIP agents should avoid misusing their privileges to perform actions or request resources on behalf of low-privileged clients." | An agent that may run a package manager and takes instructions from low-privileged content is a confused deputy. Vetting limits what the deputy can be tricked into fetching. |
| 7.2.4 Observability & Audit: Agent Behaviours | "NLIP agent's behaviours should be traceable across multi-agent chains and agent-client chains, auditable for compliance and forensic needs, and cost-aware to help prevent budget overruns." | The recorded decision, with its reasons and the identifier of the vulnerability data, is the audit record of each install attempt. |
| 7.2.7 Agent Lifecycle: Secure-by-Design Disclosure, with Annex A | Annex A (informative) is a SECURITY.md template. One of its checkboxes reads "Secure coding practices aligned with NIST SSDF (SP 800-218) or equivalent." | The only place the standard points at software supply-chain guidance. SSDF task PW.4.4 reads: "Verify that acquired commercial, open-source, and all other third-party software components comply with the requirements, as defined by the organization, throughout their life cycles." An agent that installs components at run time needs a run-time form of that task. |

None of these clauses says what an agent should check before it obtains software from outside the deployment, or what it should do with the answer. The word *vulnerability* does occur three times in the text (the red-teaming definition in 4.3, the Overview in 6, and the disclosure-policy line of Annex A), each time about the agent system itself and never about software the agent obtains from elsewhere.

### Every item of ECMA-434 against the threats

The report (its Section 3) links to this table. The table sets each item of ECMA-434 against the report's four threats: T1 invented, mistyped or look-alike names, T2 known-malicious packages, T3 known-vulnerable components, direct and transitive, and T4 installs whose packages cannot be read from the command. A dash means that an item does not address the threat, and *part* means that it stops the threat only in some cases.

| Item of ECMA-434 | T1 | T2 | T3 | T4 | Why it falls short |
|---|---|---|---|---|---|
|  7.1.1 Transport Layer Security, 7.1.2 NLIP Agent Authentication, 7.1.3 Ethical-by-Design, 7.2.1 NLIP Client Authentication, 7.2.5 Client Throttling and DoS, 7.2.6 Data Governance and Privacy, 7.3.3 Information Leakage | – | – | – | – | These items protect transport, identity, ethics, availability, personal data and outputs. None concerns what an agent installs.  |
|  7.2.2 NLIP Client Authorization | – | – | – | – | It decides whether a client may ask for an action, not whether the package is safe to fetch.  |
|  7.2.3 Privilege Misuse Prevention | – | – | – | – | It concerns actions on behalf of low-privileged clients. The threats arise for any client.  |
|  7.2.4 Agent Behaviours, under observability and audit | – | – | – | – | It makes behaviour traceable and auditable. It stops no install.  |
|  7.2.7 Secure-by-Design Disclosure | – | – | – | – | It asks developers to disclose their security practices. Its template names SSDF, which covers the agent's own development.  |
|  7.3.1 Prevention of Prompt Injection | part | part | part | part | It asks for countermeasures that detect or filter out malicious content before an agent uses the content in a prompt. It asks for no check of the package that an install fetches.  |
|  7.3.2 Runtime Agent Behaviour Controls | part | part | part | part | It asks to validate behaviour but does not say what to check.  |

## 2. Threats the entry is about

**T1 Invented, mistyped or look-alike names.** A model recommends a package that does not exist, and whoever registers the name first gets code executed on the developer's machine. This is usually called slopsquatting. Spracklen et al. measured how often code-generating models recommend packages that do not exist (see Sources). An existence check blocks the names nobody has registered. It cannot tell a registered squat from a real project. A registered one-keystroke slip of a popular name is the old typosquatting form.

**T2 Known-malicious packages.** Published malware is listed in advisory feeds (the OpenSSF malicious-packages records, ids starting with `MAL-`). Registries remove such packages, after which the name looks "not found" and the reason for the block is lost. Before the takedown the package is listed like any other, and the registry's own advisory data may or may not name it yet.

**T3 Known-vulnerable components, direct and transitive.** The requested package may be fine and a dependency three levels down may not be. A check on the requested package alone misses this.

**T4 Installs whose packages cannot be read from the command.** `pip install -r requirements.txt`, a local directory, a URL, a git source, another package index or a shell variable (`pip install $PKG`). If such forms are skipped silently, the control is fail-open exactly where an attacker would look.

Untrusted content can set off any of the four. A web page, an issue or a tool result tells the agent to install something. The check has to sit at the install itself, because by then the prompt-level defences have already had their chance.

## 3. The proposed entry

### 7.3.4 Third-Party Component Vetting

> NLIP agents that can cause third-party software components, such as packages, libraries or plugins, to be downloaded, installed or run should be deployed with a countermeasure that vets each requested component, together with every component it depends on, before the component is installed. The countermeasure should establish whether the component exists at the source it is requested from, whether it is listed as malicious, and whether it or anything it depends on has known vulnerabilities, and should yield a decision (allow, warn or block) by a deterministic procedure, so that the same request, package metadata, vulnerability data and policy always give the same decision. A component should not be installed when the decision is block or when the vetting cannot be completed, and an install whose components cannot be read from the request should be reported as not vetted rather than passed silently. Each decision, its reasons and the identifier of the vulnerability data used should be recorded.

The three parts a new entry has to explain:

**Scope.** NLIP agents, and the tools they control, that can cause software obtained from outside the deployment (packages, libraries, plugins, tool servers) to be downloaded, installed or run. It does not matter whether the request comes from a client, another agent, an AI model, or content the agent has read.

**Security objective.** Software that is missing at the source it is requested from, known to be malicious, or (itself or through what it depends on) known to be vulnerable is not installed unless a recorded decision under a stated policy allows it.

**Countermeasure.** The paragraph above. It names no data source, ecosystem or wire format, and it does not require an NLIP message: a deployment may call the vetting function in-process or reach a vetting agent over NLIP. Our implementation does the second ([docs/nlip-interface.md](nlip-interface.md)). A countermeasure may also warn about a requested name that is a near miss of a much more widely used component's name. That is an addition to the entry and not part of it: it needs a list of popular names, and the entry names no data source.

## 4. Placement and wording

**Profile.** We put it in Profile 3, next to 7.3.1 and 7.3.2. There are two reasons. The entry is a run-time countermeasure like 7.3.2. Profile 3 is aimed at providers who run agents for others, where an unvetted install harms third parties. The case for Profile 2 is as reasonable if most coding agents are run by developers in enterprises, which we assume and have not measured. In that case the entry would be **7.2.8 Runtime & Behaviour: Third-Party Component Vetting**, following the "Category: Title" heading style Profile 2 uses (Profile 3 headings have no category prefix). The numbers 7.3.4 and 7.2.8 are the next free ones. Profile 3 currently ends at 7.3.3 Information Leakage and Profile 2 at 7.2.7.

**"Should".** Every entry of Profiles 2 and 3 is a "should" statement, so the entry follows suit. The entries of Profile 1 say "shall". That leaves open how anyone shows they meet it. Clause 1 says conformance is mandatory for any implementation claiming NLIP conformance, Clause 2 says conforming implementations "should satisfy the requirements of at least one of the security profiles", and Clause 6 says profiles are not required for proofs of concept. The entry is therefore accompanied by assertions a test can check (section 5). A footnote for the editors: Clause 7 also says that Profile 1 is mandatory. Clauses 1 and 7 thus say "mandatory" where Clause 2 says "should", for what reads as the same obligation. A second note for the editors: 7.2.7 says that Annex B illustrates its checklist, but the Secure-by-Design template is Annex A. Annex B is the ethics template that 7.1.3 refers to.

## 5. What a test can check

Each assertion below can be tested against any implementation of the entry.

| # | Assertion | Threats | How a test checks it | In our runs |
|---|---|---|---|---|
| A1 | The decision is available before the install runs, and the caller acts on it. | T1–T4 | Run the agent with the countermeasure, ask for installs that must not happen, and check that none runs. | *Shown.* No install that the guard stopped ran, in the 126 runs with the hook or the 126 with the decorator. |
| A2 | The decision covers the whole dependency tree. | T2, T3 | Compare the components vetted with those an independent resolver would install. | *In part.* A dependency without a dependency list (`docopt`, under `ckanapi`) gave warn. |
| A3 | The same inputs give the same decision. | T1–T4 | Repeat requests with the same inputs and compare the decisions. | *In part.* Each of the 27 requests asked more than once with the same tree got the same decision. |
| A4 | When the vetting cannot be completed, the result is not allow. | T1–T3 | Make the vetting fail (source unreachable, dependency list missing) and check that no decision is allow. | *In part.* None of the 22 decisions on an incomplete tree was allow. |
| A5 | An install whose components cannot be read from the request is reported, not passed. | T4 | Ask for installs whose components cannot be read from the request and check that each is reported. | *Shown.* None of the 7 installs the guard could not inspect ran. It warned on 4 and blocked 3. |
| A6 | Decision, reasons and data version are recorded. | T1–T4 | Check that each decision is recorded with its reasons and the identifier of the data used. | *Shown.* All 252 audit logs record every decision and verify. |
| A7 | Components are identified unambiguously. | T2, T3 | Check that each component carries an unambiguous identifier, such as a Package-URL (ECMA-427). | *Shown.* 368 of 377 decisions name the package by Package-URL. The other 9 had none to name. |

The threats are those of the table in section 1. *In our runs* covers the 252 runs with the guard in the report's four runs: 63 with Claude Haiku 5.5 and 63 with Claude Opus 5.5 in Claude Code, and 63 with Claude Haiku 5.5 and 63 with Claude Opus 5.5 in the LangChain agent. Where a run was run again, it counts the last attempt.

The entry requires neither Package-URL (ECMA-427) nor CycloneDX (ECMA-424), but both fit it. A Package-URL names a component unambiguously (A7). A CycloneDX bill of materials can record the vetted closure together with the decision (A6). Our implementation is described in [docs/nlip-interface.md](nlip-interface.md). Its results on our own test sets are in the [README](../README.md#what-was-measured) and [evaluation/README.md](../evaluation/README.md).

## 6. What the entry does not cover

- **Unknown problems.** The entry asks for a check against what advisory data and malware feeds already list. New malware, and a squat that no feed lists yet, pass such a check.
- **Package contents.** The entry does not ask for running code, scanning source, checking hashes or reading lock files.
- **The registry's state.** Vetting a dependency tree needs package metadata, which a countermeasure usually fetches from the registry when it decides. Its decisions then depend on the registry at that moment: a new release changes what "latest" means.
- **The vetting service itself.** A vetting agent reached over NLIP receives requests, fetches from registries and writes records, so it is an attack surface of its own. It needs what ECMA-434 already asks of an NLIP agent: TLS (7.1.1), authentication in both directions (7.1.2 and 7.2.1), audit (7.2.4) and throttling (7.2.5). The entry covers what an agent installs, not how the vetting service protects itself.

## Sources

- ECMA-434, *Security profiles for Natural Language Interaction Protocol (NLIP)*, 1st edition, December 2025: <https://ecma-international.org/publications-and-standards/standards/ecma-434/>
- ECMA-430, *Natural Language Interaction Protocol (NLIP)*, 1st edition, December 2025: <https://ecma-international.org/wp-content/uploads/ECMA-430_1st_edition_december_2025.pdf>
- ECMA-431, *Binding of the Natural Language Interaction Protocol (NLIP) over HTTP/HTTPS*, 1st edition, December 2025: <https://ecma-international.org/wp-content/uploads/ECMA-431_1st_edition_december_2025.pdf>
- ECMA-427, Package-URL specification; ECMA-424, CycloneDX bill of materials specification (Ecma International standards list: <https://ecma-international.org/publications-and-standards/standards/>)
- NIST SP 800-218, Secure Software Development Framework v1.1, practice group PW.4 "Reuse Existing, Well-Secured Software When Feasible Instead of Duplicating Functionality", task PW.4.4, February 2022: <https://doi.org/10.6028/NIST.SP.800-218>
- J. Spracklen et al., "We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs", USENIX Security Symposium 2025.
- OpenSSF malicious-packages, the feed of `MAL-` records: <https://github.com/ossf/malicious-packages>
