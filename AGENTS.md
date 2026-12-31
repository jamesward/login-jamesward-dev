# login-jamesward-dev

Spring Authorization Server for MCP (DCR and CIMD) running in production as https://login.jamesward.dev (Heroku app `login-jamesward-dev`, no add-ons).

Follow the `zen-of-projects` Skill (extract it with `./gradlew extractSkillsJars`); this file records
only project-specific facts and exceptions.

## Skills

`zen-of-projects`, `zen-of-james` (from `com.jamesward:skills`, extracted to the gitignored `.kiro/skills/`).

## MCP

`javadocs` (https://www.javadocs.dev/mcp), configured in `.mcp.json` / `.kiro/settings/mcp.json` and
approved in `.claude/settings.json`. Use its `get_latest_version` for version lookups and its
source/doc tools for API questions. In Claude Code its tools are deferred: load them with ToolSearch
(search `javadocs`).

## Build & test

- Full validation: `./gradlew build`.

## Maintenance routine

`.factory/MAINTENANCE.md` (weekly), following the `zen-of-projects` Skill.

## Exceptions to zen-of-projects

- **Production service:** pushes to `main` deploy https://login.jamesward.dev, which other projects' tests (for example zio-http-mcp) use. Keep the merge policy strict; never touch Heroku config such as `JWK_RSA_PRIVATE_KEY`.

## Hostile input (adversarial review, 2026-12)

This is a deliberately open test server: public demo users (`pw` passwords), open Dynamic Client Registration, and
CIMD client metadata fetched from client-supplied URLs. Keep these when changing it:

- Rendered values (`username`, login error text) go through jte's HTML escaping; don't switch templates to raw output.
- CIMD `client_id` URLs and metadata redirect URIs stay behind `ClientIdUrlValidator` / `DefaultClientMetadataValidator`.
- Registered clients live in memory, so registrations are bounded only by the dyno's memory; nothing else persists.
- Still open (no code change made; the owner decides): no rate limiter or abuse guard on `/oauth2/register` and
  CIMD fetches, and `cimd.allow-loopback=true` is set in `application.properties`, so it also applies in production.
  Details are in the private security-findings repo.
