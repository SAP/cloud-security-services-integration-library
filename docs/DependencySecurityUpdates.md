<!-- SPDX-FileCopyrightText: 2026 SAP SE or an SAP affiliate company and Cloud Security Client Java contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Dependency updates and Spring Boot 3 compatibility

## Public Spring baselines

The normal modules use Spring Boot **4.1.3**, Spring Framework **7.0.11** and
Spring Security **7.1.3**. The Spring Boot 3 compatibility modules
(`spring-security-3`, `spring-security-3-starter`, `token-client-spring-3`)
use Boot **3.5.16**, Framework **6.2.19** and Security **6.5.11** through the
shared `legacy3.*` properties. Reactor is **3.9.0**.

All selected releases are available on Maven Central. The previous
Enterprise-only Boot 3.5.18 / Framework 6.2.21 / Security 6.5.13 baseline
has been removed: no Spring Enterprise repository or entitlement is required.
Boot, Framework and Security stay aligned within each Spring generation;
the token-client compatibility module also overrides the Boot/Security BOMs.

## Dependency alignment

| Family | Version |
| --- | --- |
| Jetty / Caffeine | 12.1.16 / 3.3.1 |
| Apache HttpClient 5 / HttpCore 5 | 5.6.6 / 5.5.1 |
| ActiveMQ Classic / Artemis | 6.4.0 / 2.57.0 |
| Commons Lang / Hazelcast | 3.22.0 / 5.7.0 |
| MariaDB JDBC / R2DBC | 3.5.11 / 1.4.2 |
| RabbitMQ / OpenTelemetry | 5.38.0 / 1.68.0 |
| Log4j / Logback | 2.26.1 / 1.6.8 |
| Embedded Tomcat, Boot 3 / Boot 4 | 10.1.63 / 11.0.30 |
| Mockito / JUnit | 5.25.0 / 6.1.3 |
| Surefire / JaCoCo / Central publishing plugin | 3.6.1 / 0.8.16 / 0.12.0 |

These are dependency-management overrides, not additions of unused runtime
dependencies. Explicit Logback pins use the parent property to avoid mixed
Classic/Core versions. MySQL stays on its existing 9.7.0 major rather than
adopting Boot's newer calendar-version major.

## Dependabot review (2026-12-11)

- **#2079:** incorporate Reactor 3.9, Jetty and Mockito. Jetty is advanced to the
  newer public 12.1.16 patch release. Do not adopt the Boot 4.2 / Framework 7.1 /
  Security 7.2 stack: Boot 4.2 removes `org.springframework.boot.env.EnvironmentPostProcessor`,
  which the library still implements, and its BOM also changes unrelated majors.
  A source/API migration is outside this dependency-only update.
- **#2072:** do not mix Framework 7.1.0 with the compatible Boot 4.1 baseline;
  retain the aligned, patched Framework 7.0.11 release instead.
- **#2073:** do not apply: it changes the Boot 3 compatibility modules' OAuth2
  version from 6.x to 7.2.0. Those modules retain the public 6.5.11 baseline.
- The default-branch Dependabot configuration rejects all Maven major-version
  upgrades on both `main` and `main-3.x`; grouping alone does not reject majors.

This review does not merge or close the separate Dependabot PRs.

## Remaining constraints

- Public availability is not a claim that all security advisories are resolved.
  Returning to the last public Spring 3 baseline removes Enterprise-only fixes;
  assess remaining Spring advisories separately before release.
- Derby's published CVE-2022-46337 fix requires Java 21; Java 17 remains supported.
- The original Querydsl 5.1.0 coordinates have no identified fixed minor release.
- No fixed Infinispan CLI 15.x release was identified for the Boot 3 modules;
  upgrading to 16.x is outside the no-major-upgrade policy.
- A WAR's container/buildpack Tomcat must be assessed independently of the
  embedded Tomcat versions managed here.

## Verification

Version availability is checked directly against Maven Central. Build validation
uses Java 17, Central-only Maven mirrors and an isolated local repository, with
no Enterprise settings or Enterprise artifacts from the user's local cache.
Earlier advisory counts and Enterprise-build results do not apply to this revision.

- `clean install`: all 14 reactor modules pass; **1,323 tests**, no failures or
  errors, two existing skips. Configured Javadoc, JaCoCo, PMD, CPD and SpotBugs
  goals run without command-line skip flags.
- Effective dependency management contains **no major-version increases**
  against the upstream baseline, including the Boot 3 compatibility modules.
- **1,018** selected/updated dependency POMs were checked on Maven Central;
  none were unavailable.
- `java-security-it`: **13 tests**, no failures or errors. All seven CI samples
  package successfully against the locally built 4.3.1 artifacts.
