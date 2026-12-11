<!-- SPDX-FileCopyrightText: 2026 SAP SE or an SAP affiliate company and Cloud Security Client Java contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Dependency updates on the 3.x line

## Public Spring baseline

Spring Boot **3.5.16**, Spring Framework **6.2.19** and Spring Security
**6.5.11** are the latest releases in these major lines available on Maven
Central at the time of this review. The previous Enterprise-only Boot 3.5.18 /
Framework 6.2.21 / Security 6.5.13 pins have been removed. No Spring Enterprise
repository or entitlement is required. Security and OAuth2 stay aligned on 6.x.

## Dependency alignment

| Family | Version |
| --- | --- |
| Jetty / Caffeine / Reactor | 12.1.16 / 3.3.1 / 3.9.0 |
| Apache HttpClient 5 / HttpCore 5 | 5.6.6 / 5.5.1 |
| ActiveMQ Classic / Artemis | 6.4.0 / 2.57.0 |
| Commons Lang / Hazelcast | 3.22.0 / 5.7.0 |
| MariaDB JDBC / R2DBC | 3.5.11 / 1.4.2 |
| RabbitMQ / OpenTelemetry | 5.38.0 / 1.68.0 |
| Log4j / Logback | 2.26.1 / 1.6.8 |
| Embedded Tomcat | 10.1.63 |
| Jackson 2 / Netty | 2.23.0 / 4.1.142.Final |
| PostgreSQL / FreeMarker / Undertow | 42.7.15 / 2.3.35 / 2.3.27.Final |
| Bouncy Castle test-helper dependencies | jdk18on 1.87 |
| Mockito / JUnit | 5.25.0 / 5.14.5 |
| Surefire / JaCoCo / Central publishing plugin | 3.6.1 / 0.8.16 / 0.12.0 |

The parent overrides older Boot BOM defaults without adding unused runtime
dependencies. Jackson and Netty BOMs retain public updates independently of the
last OSS Spring 3 BOM. Bouncy Castle `jdk15on` dependencies remain excluded from
the JWT test helper, which uses the published `jdk18on` family instead.

## Dependabot review (2026-12-11)

- **#2088:** incorporate Jetty, Caffeine, Reactor, Mockito, JUnit, Logback,
  Surefire, JaCoCo and the Central publishing plugin. The publishing plugin
  declarations in the root and BOM module are both updated.
- **#2090:** incorporate HttpClient 5.6.6 and JUnit 5.14.5.
- No major-version upgrade is included. Spring remains on Boot 3 / Framework 6 /
  Security 6 and JUnit remains on 5. The default-branch Dependabot configuration
  blocks Maven major upgrades on both release lines.
- The hybrid sample's unavailable Jakarta logging 3.7.3 pin is replaced by the
  published 3.8.6 release, within the same major line.
- The `spring-xsuaa-it` test application supplies its explicitly configured UAA
  domain to `XsuaaDefaultEndpoints`, instead of querying absent VCAP credentials.
  This is a test-fixture correction, not a change to library production code.
- The WebFlux sample's IAS test configuration declares the trusted `localhost`
  domain explicitly, matching the already-corrected `main` configuration.

This review does not merge or close the separate Dependabot PRs.

## Remaining constraints

- Public availability does not mean all security advisories are resolved.
  Returning to the last public Spring 3 baseline removes Enterprise-only fixes;
  remaining Spring advisories need a separate release-risk assessment.
- Derby's published CVE-2022-46337 fix requires Java 21; Java 17 remains supported.
- No fixed Infinispan CLI 15.x release was identified; upgrading to 16.x would
  violate the no-major-upgrade policy.
- The original Querydsl 5.1.0 coordinates have no identified fixed minor release.
- A WAR's container/buildpack Tomcat is independent of the embedded Tomcat pin.

## Verification

Version availability is checked directly against Maven Central. Build validation
uses Java 17, Central-only Maven mirrors and an isolated local repository, with
no Enterprise settings or Enterprise artifacts from the user's local cache.
Earlier advisory counts and Enterprise-build results do not apply to this revision.

- `clean install`: all 15 reactor modules pass; **1,095 tests**, no failures or
  errors, three existing skips. Configured Javadoc, JaCoCo, PMD, CPD and SpotBugs
  goals run without command-line skip flags.
- Effective dependency management contains **no major-version increases**
  against the upstream baseline.
- **413** selected/updated dependency POMs were checked on Maven Central;
  none were unavailable.
- `java-security-it` and `spring-xsuaa-it`: **17 tests each**, no failures or
  errors. All eight CI samples package successfully against the locally built
  3.7.7 artifacts, including the corrected test fixtures described above.
