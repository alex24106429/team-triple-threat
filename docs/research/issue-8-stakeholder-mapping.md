# Issue #8 - Stakeholder Mapping

**Project:** AI-Assisted Windows EDR - Team Triple Threat  
**Design Thinking phase:** Empathize (input for Define and Ideate)  
**Date:** 2 December 2026  
**Status:** Initial stakeholder map - relationships and priorities pending interview validation  
**Related research:** [Issue #26 - User Group Research](issue-26-user-group-research.md)

## Research objective

Our project aims to help self-employed professionals (zzp'ers) with limited cybersecurity knowledge understand suspicious activity on their Windows computers and make informed decisions about it. However, the consequences of a security incident or an incorrect security decision can extend beyond the person using the computer. Clients, IT professionals, software providers and other parties may also be affected.

The purpose of this stakeholder analysis is to identify these parties, understand their relationships and interests, and decide whose input should influence the design and evaluation of our AI-assisted Endpoint Detection and Response (EDR) prototype.

**Main research question:** How are self-employed professionals, their clients, IT and cybersecurity experts, and existing security providers connected, and what do these relationships imply for the safety, usability, privacy and potential adoption of our EDR?

We use the target audience defined in our Project Plan and issue #26, together with public sources and a power–interest mapping method [1]. The relationships below describe an expected ecosystem, not a confirmed network of participating organisations. No interviews, partnerships or user-testing results are claimed as completed.

## 1. Stakeholder identification

Our primary audience remains self-employed professionals in the Netherlands who manage their own Windows 11 computer, have limited cybersecurity knowledge and do not have ongoing professional IT support. Windows 10 is a possible initial VM test environment, not a confirmed change to our intended audience. Platform compatibility and the test environment still need confirmation, as described in issue #26.

### Primary stakeholders

| ID | Stakeholder | Role and relationship to the project | Main interests and potential concerns |
| --- | --- | --- | --- |
| S1 | Self-employed professionals (zzp'ers) | Intended end users, potential customers and decision-makers for their own devices. | Understandable alerts, safe decisions, minimal interruptions, affordable protection and control over their data. |
| S2 | Clients of zzp'ers | Indirect beneficiaries and potentially affected third parties. They exchange documents or other information with freelancers and depend on their services. | Confidentiality of client information, continuity of services, trust and responsible handling of security incidents. |
| S3 | IT and cybersecurity experts | Potential advisers, occasional support providers and technical reviewers. They may help freelancers investigate incidents or advise them about security software. | Accurate and verifiable explanations, safe containment, limited false positives and clear communication of AI limitations. |
| S4 | Existing antivirus and EDR providers | Supply existing endpoint protection. Examples include Microsoft Defender Antivirus and commercial EDR vendors. They are alternatives or complementary providers, not confirmed partners. | Their products must remain functional; possible overlap, conflicting response actions, compatibility and maintenance requirements. |

S1 is the central stakeholder because the freelancer makes decisions about installation, use and responses to alerts. S2 is included because a person can be affected by the product even when they never use it. S3 provides specialist knowledge that the intended audience may lack. S4 represents the existing security environment in which our prototype would operate.

### Supporting and contextual stakeholders

| ID | Stakeholder | Role and relevance |
| --- | --- | --- |
| S5 | Team Triple Threat | Designs, implements, tests and documents the prototype; responsible for translating stakeholder findings into requirements and improvements. |
| S6 | Project supervisor / AI for Good Minor | Reviews project progress, gives feedback and approves the project plan or significant changes. |
| S7 | Windows, application and detection-tool providers or maintainers | Microsoft as OS provider, application developers, Sysmon and Sigma maintainers. Their tools, updates, event coverage and application behaviour affect technical feasibility. |
| S8 | External AI service provider, if selected | Would process limited forensic context if cloud inference is used. Service availability, costs, privacy terms and data handling may affect the project. Local inference avoids this external inference dependency but still requires testing. |
| S9 | Dutch Data Protection Authority (AP) | Regulatory stakeholder concerned with the protection of personal data. Not a project partner or an assumed source of product approval. |
| S10 | National Cyber Security Centre (NCSC) | Provides public guidance for improving digital resilience, including basic measures for businesses [3]. Used as a research resource rather than a confirmed partner. |

These supporting stakeholders are relevant but do not all need to be interviewed for the current MVP. We focus our limited research capacity on S1 and S3 and investigate the remaining relationships through public documentation and user feedback. Where appropriate and feasible, we may seek direct client input without accessing confidential client information.

## 2. Stakeholder relationship map

The diagram places the self-employed professional at the centre of the security ecosystem. Arrows are labelled to show the type of relationship rather than simply listing connected parties.

```mermaid
flowchart LR
    U["S1: Self-employed<br/>professional"]
    C["S2: Clients"]
    E["S3: IT and<br/>cybersecurity experts"]
    P["S4: Existing security<br/>providers"]
    T["S5: Team Triple Threat"]
    D["AI-assisted EDR<br/>prototype"]
    S["S6: Supervisor"]
    W["S7: OS and software<br/>providers / maintainers"]
    A["S8: External AI provider<br/>(conditional)"]
    R["S9: Data Protection<br/>Authority"]
    N["S10: NCSC"]

    C <-->|"Assignments, documents and services"| U
    U <-->|"Advice and incident support, if sought"| E
    U <-->|"Existing protection and alerts"| P
    E -->|"Independent technical review"| T
    U -->|"Needs, feedback and response choices"| D
    D -->|"Evidence, explanation and uncertainty"| U
    U -->|"Interview and usability feedback"| T
    T -->|"Design, development and testing"| D
    P -.->|"Compatibility and response overlap"| D
    S <-->|"Feedback, progress and scope approval"| T
    W -->|"Platform, telemetry and rule dependencies"| D
    D -.->|"Minimised context, only if cloud AI is enabled"| A
    A -.->|"Advisory inference output"| D
    R -.->|"Data protection oversight"| U
    R -.->|"Applicable privacy obligations"| T
    N -.->|"Public cybersecurity guidance"| U
    N -.->|"Research guidance"| T

    classDef primary fill:#dbeafe,stroke:#2563eb,color:#172554;
    classDef prototype fill:#dcfce7,stroke:#15803d,color:#14532d;
    classDef supporting fill:#f1f5f9,stroke:#64748b,color:#1e293b;
    class U,C,E,P primary;
    class D prototype;
    class T,S,W,A,R,N supporting;
```

**Legend:** Blue = primary stakeholders; green = proposed product; grey = supporting/contextual stakeholders. Solid arrows describe direct or intended operational/research relationships; dashed arrows represent contextual dependencies, oversight or conditional relationships. Neither type of arrow proves that an external party is already involved. The diagram does not imply that clients or experts receive live telemetry from the EDR.

### Key relationships and their implications

| Relationship | What is exchanged or expected? | Implication for the project | Status |
| --- | --- | --- | --- |
| S1 ↔ S2: Freelancer and client | Assignments, files, service delivery and trust. | Protect client information and minimise work interruptions. A false freeze can delay delivery; an undetected incident can expose information. | Expected; investigate actual workflows. |
| S1 ↔ S3: Freelancer and expert | Advice or incident support when available. | Make alerts understandable without requiring an expert, but allow users to recognise when specialist help is needed. | Access to and willingness to seek support unknown. |
| S1 ↔ S4: Freelancer and security provider | Protection, alerts and possibly subscription fees. | The prototype should complement existing antivirus and must offer a meaningful reason for additional installation. | Existing products documented [4][5]; actual usage and preferences unknown. |
| S3 → S5: Expert and project team | Review of detection, explanation accuracy, privacy and safe actions. | Ask experts to challenge unsafe assumptions and identify benign activities that could trigger false alerts. | Expert review planned; no participation confirmed. |
| S1 ↔ prototype/team | Feedback, security evidence, explanations and authorised response decisions. | Develop accessible alerts and use comparative tests to check whether contextual AI improves comprehension. | Planned MVP and evaluation. |
| S4/S7 → prototype | Operating-system interfaces, rule sets, updates and compatibility constraints. | Keep normal security software enabled during relevant compatibility tests; document supported versions and limitations. | Technical dependencies identified; compatibility not yet proven. |
| Prototype ↔ S8: AI provider | Limited context and model output, if external inference is enabled. | Avoid raw telemetry transfer; minimise data, disclose external processing and preserve safe behaviour if AI is unavailable. | Conditional; provider and deployment choices need confirmation. |
| S5 ↔ S6: Team and supervisor | Progress, feedback and decisions about scope. | Record decisions and feedback in GitHub; obtain approval for significant changes. | Established project process. |

The CBS Cybersecuritymonitor 2025 reports that in 2024, 33% of surveyed zzp'ers performed ICT security activities themselves, 8% used an external company, 2% combined internal and external work, and 57% were recorded as not applicable in the published chart [2]. The separate StatLine category is described in issue #26. These figures support investigating different support relationships rather than assuming every freelancer works alone. They do not measure access to occasional advice, technical knowledge, or demand for our EDR.

Microsoft already provides built-in antivirus for Windows and a commercial endpoint security offering for small and medium-sized businesses [4][5]. This makes existing providers important stakeholders in the wider ecosystem. Our positioning is complementary; we have not demonstrated that our prototype is more effective than these products or compatible with every configuration.

## 3. Power–interest matrix

A power–interest matrix helps decide which stakeholders should receive the most attention during a project [1]. Here, **power** means the ability to influence the MVP's design, delivery or adoption; **interest** means the expected degree of concern or involvement in this particular prototype, not cybersecurity in general.

We use a simple High/Low classification instead of numerical scores because we have not yet collected stakeholder feedback. The classifications are preliminary team hypotheses. Low interest does not mean low importance or low risk of harm.

| | Low expected interest | High expected interest |
| --- | --- | --- |
| **High power** | **Keep satisfied / address constraints:** S4 existing security providers, S7 platform and tool providers, S8 external AI provider (if used), S9 AP. | **Manage closely:** S1 zzp'ers, S5 project team, S6 supervisor. |
| **Low power** | **Monitor / use public information:** S10 NCSC in relation to this specific MVP. | **Consult / keep informed:** S2 clients, S3 experts who participate in review. |

### Justification of classifications

- **S1 - High power, high interest:** The intended users can reject the tool, and their needs should shape requirements. High interest is assumed for users with relevant problems; interviews may reveal little interest in additional monitoring.
- **S2 - Low direct power, potentially high interest:** Clients may depend on the confidentiality of their information and timely services, but normally do not control the freelancer's personal computer. Contractual requirements can increase their influence; this should be investigated.
- **S3 - Low formal power, potentially high interest:** Experts can influence design through evidence and advice, although they do not normally control MVP decisions. Their interest depends on whether they agree to participate.
- **S4/S7 - High technical influence, low assumed project-specific interest:** Providers can affect compatibility and available functionality, even if they have no interest in a student project.
- **S5/S6 - High power and high interest:** The team implements the project and the supervisor reviews progress and scope.
- **S8 - High conditional influence, low assumed project-specific interest:** If a cloud model is used, changes to its availability, terms or behaviour can affect AI triage. The dependency is not necessary for deterministic detection and containment.
- **S9 - High regulatory influence, low assumed project-specific interest:** Applicable privacy obligations constrain the design; the AP is not expected to participate in the project.
- **S10 - Low direct project power and interest:** NCSC provides relevant public guidance but does not manage our MVP.

This matrix prioritises engagement, not whose rights matter most. In particular, clients and other people whose information could appear in telemetry must be considered even if they have little direct influence on development.

## 4. Conflicting interests and design decisions

Stakeholders may want different outcomes. A useful stakeholder map should therefore influence product choices, not just identify people.

| Conflict | Potential harm | Proposed design decision | Evidence or test needed |
| --- | --- | --- | --- |
| Fast containment versus uninterrupted work (S1, S2, S3) | A legitimate application may be paused or terminated, disrupting client work or causing loss of unsaved data. | Use deterministic containment under defined conditions, critical-process safeguards and authorised Resume/Terminate decisions. | Test Plan T2–T3; issue #18; ask users about actual work interruptions. |
| Rich AI context versus data confidentiality (S1, S2, S8, S9) | Process metadata may contain client names, document paths, usernames or credentials. | Keep raw detection local; provide only necessary redacted context through read-only RPCs; require informed opt-in for external inference and assess legal obligations separately. | Issue #21; T5–T6; inspect seeded test payloads and logs. |
| Easy-to-follow advice versus reliable expert interpretation (S1, S3) | A confident but wrong AI explanation may cause the user to resume a harmful process or terminate a safe one. | Show evidence, uncertainty, limitations and the original alert; do not grant the AI privileged response authority. | T4–T5; issue #25; comparative comprehension and automation-bias testing. |
| Extra protection versus existing antivirus, setup and cost (S1, S4) | Users may reject duplicate alerts, additional installation effort or performance overhead. | Keep existing protection, avoid unsupported claims of superiority and investigate whether contextual alerts justify the extra tool. | Interviews (#9–#10), compatibility checks and T7 performance testing. |
| Technical detail versus accessibility (S1, S3) | Non-experts or users with accessibility needs may be excluded by jargon or unclear controls. | Use plain-language explanations, readable labels and optional supporting technical details. | User comprehension tests and feedback from participants with varied technical confidence. |

### Privacy responsibilities

A freelancer may process personal information for their own business or on behalf of a client. The applicable roles depend on who determines the purpose and means of processing [6]. If the prototype ever processes real personal data or sends it to an external AI service, the team must evaluate the relevant roles, legal basis, data minimisation and contractual safeguards. User opt-in alone does not establish permission to disclose another person's information. Any applicable breach-notification responsibilities must also be assessed; the prototype is not a compliance or breach-reporting service.

For this student project, participant evaluations use fictional or pre-recorded scenarios on prepared systems. Do not collect real client files, private logs, credentials or other unnecessary identifying information. Do not publish private interview recordings or personal details in GitHub. Redaction reduces risk but cannot guarantee that all secrets are removed.

## 5. Stakeholder engagement and research plan

The following plan connects this map to issue #9 (interview preparation), issue #10 (interviews) and the existing Test Plan. It distinguishes direct engagement from public-source research.

| Stakeholder | Planned engagement | Information to collect | Expected output |
| --- | --- | --- | --- |
| S1: 5–8 eligible Dutch zzp'ers | Semi-structured interviews (Weeks 12–14); later invite eligible users for comparative testing (Weeks 15–17). | Current protection, real alert experiences, support access, client responsibilities, acceptable interruption, privacy and reasons to adopt or reject EDR. | Anonymised findings, evidence-based personas and empathy maps, prioritised needs. |
| S3: 1–2 cybersecurity practitioners | Expert interviews and later technical review if available. | False-positive risks, evidence needed for safe decisions, interaction with Defender, privacy and AI failure cases. | Expert findings, technical constraints and test scenarios. |
| S2: Clients | Explore client-related responsibilities through user interviews; direct client input only if feasible and separately agreed. | Confidentiality expectations and consequences of service interruption. | Indirect-impact findings; clearly mark whether client input is first-hand or reported by a freelancer. |
| S4/S7: Providers and maintainers | Review official product and technical documentation; run relevant VM tests. | Existing capabilities, requirements, dependencies and compatibility. | Documented comparison and test evidence. |
| S8/S9/S10: AI provider, AP and NCSC | Review relevant public documentation and provider terms once selected. | External processing conditions, privacy constraints and security guidance. | Privacy and dependency decisions; no implied endorsement. |
| S5/S6: Team and supervisor | Weekly team coordination, peer review and supervisor meetings. | Scope agreement, research progress, feasibility and feedback. | GitHub decisions, reviewed documentation and tracked changes. |

The Test Plan aims for 5–6 target users in later usability testing, with additional recruitment if feasible, and at least one cybersecurity practitioner for review. These are separate evaluation targets from the exploratory interviews. Report the actual numbers and overlap between interview and test participants.

### Questions arising from the stakeholder map

These are input questions for the full interview guide in issue #9, not a replacement for it.

| Relationship | Neutral question for follow-up |
| --- | --- |
| Freelancer ↔ client | What kinds of digital information do you handle for clients, and what would happen if you could not access your work computer for a day? Please do not share actual client documents. |
| Freelancer ↔ expert | When you last had a computer security concern, where did you turn for help, if anywhere? |
| Freelancer ↔ security provider | Which security tools do you currently use, and what influenced your choice? |
| Freelancer ↔ AI-assisted EDR | What information would you need before deciding whether to stop or resume an unfamiliar process? |
| Expert ↔ project | What evidence would you require before advising a user to terminate or resume a process? In which situations could such advice be harmful? |
| Freelancer ↔ privacy stakeholders | What computer activity would you be comfortable allowing a security tool to analyse, and what would you prefer to keep private? |

### Updating the stakeholder map

After the interviews, review whether the identified stakeholders, relationships and power–interest classifications still reflect the findings. Record conflicting experiences and unexpected parties. Do not interpret a small convenience sample as representative of all Dutch freelancers. Update the map when evidence changes it, and obtain supervisor agreement for material changes to project scope.

Use participant IDs (e.g. U01 for a user, E01 for an expert), and reference anonymised interview summaries. Keep participation voluntary and obtain consent before recording. The following traceability table is a template; no findings have been entered yet.

| Finding ID | Stakeholder / evidence reference | Finding or contradiction | Design decision and GitHub issue | Follow-up test / result |
| --- | --- | --- | --- | --- |
| F01 | Pending interviews | Not yet collected | Pending | Not tested |

This makes it possible to show how user research changes our product rather than merely documenting a theoretical stakeholder map.

## 6. Connection to the assessment rubric

The stakeholder map is evidence of the Empathize phase and informs the Define, Ideate, Prototype and Test phases. It supports the existing Project Plan and the intended societal contribution to SDG 9 (digital resilience) and SDG 16 (reducing harm from digital crime). These are intended contributions, not measured outcomes.

| Group Project criterion | Contribution of issue #8 | Evidence still needed |
| --- | --- | --- |
| K1 - Approved plan | Uses the same target audience and MVP scope as our Project Plan. | Confirm approval and agree any major changes with the supervisor. |
| K2 - Product and process on GitHub | Provides a relationship map, stakeholder analysis and a plan for recording feedback. | Commit and review this document, then document the remaining design-thinking phases and final product. |
| K3 - AI is essential | Identifies the intended value of contextual AI explanations for non-expert decision-makers. | Show through comparisons that contextual AI adds meaningful value beyond static guidance. |
| Creativity | Identifies competing interests and alternative approaches, including existing antivirus, human support and static guidance. | Generate and compare solution ideas based on actual stakeholder findings. |
| Commitment | Defines next steps and connects research to GitHub tasks. | Demonstrate personal contributions, regular progress and feedback acted upon. |
| Justification of choices | Links proposed decisions to stakeholder relationships, supporting research, privacy risks and test plans. | Trace actual interview findings and test results to accepted and rejected decisions. |
| Explainability | Identifies the need for understandable evidence, uncertainty and bounded AI authority. | Demonstrate these features and documented failure examples in the product. |
| Impact of AI | Identifies direct and indirect beneficiaries, potentially harmed or excluded people, and mitigations. | Evaluate with real users and experts, report limitations and show improvements based on their feedback. |

The rubric's highest performance levels require real evidence, not just plans. This initial map does not establish that the criteria have been achieved. For the individual portfolio, keep personal notes about how the map was checked, revised and used in decisions; the AI-assisted document itself is not evidence of individual learning.

## 7. Conclusion and next steps

Self-employed professionals are the central stakeholders, but they are part of a broader security ecosystem. Their clients depend on confidentiality and continuity, cybersecurity experts can help evaluate technical safety, and existing security providers shape the environment in which our product must operate.

Our key design priority is to balance understandable security decisions with reliable protection, privacy and minimal disruption. We should not assume that users want an extra EDR simply because cybersecurity is important. The interviews must investigate whether the expected relationships and needs exist in practice, and comparative tests must determine whether the AI component helps users.

**Proposed completion criteria for the initial issue #8 deliverable:**

- [x] Identify the four stakeholder groups requested in the issue.
- [x] Visualise and explain their relationships.
- [x] Document interests, influence, conflicts and possible harms.
- [x] Connect stakeholder needs to design decisions, follow-up issues and evaluation.
- [ ] Obtain team review and revise if necessary.
- [ ] Commit and submit the documentation through the research pull request.

The initial desk-research map can be reviewed and completed before the interviews. Validation and revisions should continue through issues #9 and #10 and later testing. Do not treat the checked items as completed user research.

## 8. Sources

Public sources consulted on 2 December 2026:

1. UK Government Analysis Function. [Stakeholder mapping](https://analysisfunction.civilservice.gov.uk/policy-store/stakeholder-mapping/). Method for identifying stakeholders and assessing power and interest; our simplified classifications are proposed specifically for this project.
2. Statistics Netherlands (CBS). [Cybersecuritymonitor 2025 - Cybersecuritymaatregelen door bedrijven](https://dashboards.cbs.nl/longreads/2026/cybersecuritymonitor-2025/cybersecuritymaatregelen.html). Figure 2.5, responsibility for ICT security activities in 2024.
3. National Cyber Security Centre (NCSC). [Basisprincipes van digitale weerbaarheid](https://www.ncsc.nl/basisprincipes). General digital resilience guidance.
4. Microsoft Learn. [Microsoft Defender Antivirus in Windows overview](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows). Existing antivirus capabilities and platform context.
5. Microsoft Learn. [What is Microsoft Defender for Business?](https://learn.microsoft.com/en-us/defender-business/mdb-overview). Example of a commercial endpoint security offering for smaller businesses.
6. Autoriteit Persoonsgegevens (AP). [Verantwoordelijke en verwerker](https://autoriteitpersoonsgegevens.nl/themas/basis-avg/avg-algemeen/verantwoordelijke-en-verwerker) and [Zo meldt u als verwerker een datalek](https://autoriteitpersoonsgegevens.nl/themas/beveiliging/datalekken/zo-meldt-u-als-verwerker-een-datalek). Guidance on data protection roles and incident responsibilities.

**Internal documents:**

- [Issue #26 - User Group Research](issue-26-user-group-research.md).
- Team Triple Threat, *Project Plan: AI-Assisted Windows EDR*, Sections 3–7 (scope, users, AI, ethics and collaboration).
- Team Triple Threat, *Test Plan: AI-Assisted Windows EDR*, T2–T7 and Section 2 (technical testing and testing with real users).
- AI for Good Minor, *Group Project* assessment criteria and *Individual learning goals* rubric.

**Related GitHub issues:** [#8](https://github.com/alex24106429/team-triple-threat/issues/8), [#9](https://github.com/alex24106429/team-triple-threat/issues/9), [#10](https://github.com/alex24106429/team-triple-threat/issues/10), [#18](https://github.com/alex24106429/team-triple-threat/issues/18), [#21](https://github.com/alex24106429/team-triple-threat/issues/21), [#25](https://github.com/alex24106429/team-triple-threat/issues/25), [#26](https://github.com/alex24106429/team-triple-threat/issues/26).

**AI-use disclosure:** ChatGPT assisted with public-source research, stakeholder identification, diagram design and drafting.
