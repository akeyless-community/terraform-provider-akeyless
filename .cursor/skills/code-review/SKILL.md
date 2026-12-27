---
name: code-review
description: Review Terraform provider diffs for SDK-delta completeness, Terraform lifecycle correctness, refresh/import state, tests, documentation, and repository conventions.
---

# Terraform Provider Code Review

Review the actual diff and its base branch. Report only findings supported by code, API behavior, or test evidence.

Do not edit code, commit, push, or post PR comments unless the user explicitly asks.

## Review scope

1. Identify the changed provider resources, data sources, tests, documentation, and registration.
2. For SDK-sync work, compare the SDK delta in the exact `go.mod` version with the provider diff.
3. An SDK field does not prove public support. Confirm that the Gateway/CLI/API accepts and returns the field before exposing it in Terraform.
4. Review the full resource lifecycle, not only the Create request.

## CRUD capability proof

For every new or changed Create, Read, Update, or Delete handler:

- Identify the exact SDK method, request type, and response fields available in the current SDK version.
- Verify that the Gateway/API accepts that operation for this resource type. A generic item operation is valid only when the resource type supports it.
- Create, Update and Delete must use the SDK method of that same type, or the generic operation the existing resources of that family already use. Do not borrow the method of another type: an F5 rotated secret was once updated through the *custom* rotated secret method. If the type has no Update method, report it and do not add the resource.
- Do not invent an Update flow through local state changes, a Terraform Read call, or an undocumented sequence of API calls.
- If the API cannot update a field, do not expose it as mutable. Use `ForceNew` only for an intentional, tested delete-and-recreate lifecycle.
- A field in the SDK Update struct is not proof that it can be updated. Check the CLI usage text and validation, or the server code: `acme_url` and `scep_challenge_type` are in the Update struct, but the server refuses to change them.
- Never use `ForceNew` on a field that Create rejects. Terraform deletes the resource and then cannot create it again. Expose the field as read-only instead (`scep_ra_key_name` on the PKI issuer).
- Tests must change a configured value and prove both the remote object and refreshed Terraform state contain the new value.

## Code style

Before adding or reviewing fields, inspect the closest existing resource and follow its established shape:

- Keep schema placement, naming, request construction, API-response mapping, and error handling consistent with nearby code.
- Reuse existing types and helpers. Do not add a new abstraction only for one field.
- Declare every field in the resource's own `Schema`. A shared helper may define one field or map values to and from the API, but must not add a group of fields to the schema.
- Move the mapping code of related fields into a helper only when the helper owns the complete logical group. Do not move only some related fields into a special helper without a clear reason.
- Preserve existing conditional behavior. If surrounding fields are set only when the API returns their map keys, new fields should do the same.
- Prefer simple explicit field mappings when that is the pattern in the resource. Do not introduce templates, reflection, or generic maps only to reduce repeated lines.
- Use `common.HandleReadError` and existing read-error conventions. Do not call a Terraform Read handler from Create or Update.
- A 404 on Read (item deleted outside Terraform) is handled once for all resources in `wrapRead` (`akeyless/retry.go`). Do not add per-resource 404 or `d.SetId("")` handling in Read.
- When a field belongs to a resource family, check every equivalent resource type for consistent support or an explicit reason to differ.

## Field lifecycle checklist

For each new or changed field, review:

- **Schema:** type, `TypeList` versus `TypeSet`, `Elem`, item limits, default, sensitivity, `Computed`, `ForceNew`, conflicts, path normalization, and description.
- **Create and Update:** send the value only when the public API supports it and the Terraform configuration requires it.
- **Read:** set each writable value returned by the API. Check all `d.Set` errors.
- **Import:** reuse the resource Read function when it creates the same Terraform state.
- **Delete:** check whether replacement or deletion can cause unexpected external effects.
- **Tests and docs:** cover the behavior users receive and describe it accurately.

Never remove an existing schema field without explicit backward-compatibility approval.

When a field is added to an existing resource, check the upgrade for users who do not set it:

- With no value on the server, the plan must stay empty. An `Optional` + `Computed` map fails this: the plugin SDK shows a change until the map is stored in state.
- With a value already on the server, the plan must not remove it. Read it back, and suppress the diff when the config does not set the field.

## SDK version changes

- When the SDK changes the type of a field, check the shared helpers that receive it. `GetAkeylessPtr` takes `interface{}`, so an unsupported type compiles and panics only at apply time (`*bool` to `NullableBool` in v5.0.47).
- When the SDK removes a field, keep it in the schema with `Deprecated` and stop sending it.

## State and update rules

- Preserve the API difference between an absent map key and an explicit empty value:

  ```go
  value, ok := attributes["field_name"]
  if ok {
      // Set the Terraform field.
  }
  ```

- Do not send Terraform zero values (`""`, `false`, empty list) unless the user configured or changed that field. A zero value can unintentionally clear remote settings.
- A no-op Update handler is wrong when the changed Terraform field must change remote state.
- Use `ForceNew` only after checking the whole replacement flow: delete, create, possible external writes, and temporary loss of association.
- If update or replacement is unsafe or unsupported, make that Terraform behavior explicit and test it.
- An unordered collection must not cause a replacement plan solely because its API response order differs.
- Do not expose computed-only or debug-only API values as configurable Terraform fields without a user-facing need.
- Mark passwords, keys, tokens, and credentials `Sensitive: true`. Use `WriteOnly` only when Terraform must not retain the value.

## Provider coding rules

Check the diff against the repository coding rules. Report each rule the diff breaks as a finding:

- `.cursor/rules/general.mdc`: schema conventions, sensitive fields, SDK fields to ignore, deprecated APIs and resources, naming, SDK import convention.
- `.cursor/skills/add-new-command/SKILL.md`: new resources and data sources.
- `.cursor/skills/update-existing-command/SKILL.md`: changes to existing resources.

## Test rules

- Prefer explicit, readable HCL over templates that hide resource behavior.
- Test create, refresh/read, a meaningful update when supported, import when applicable, and cleanup.
- Use different values in create and update configurations whenever the API can change them.
- A final `PlanOnly` step is valid only when an earlier step already applied the change and the plan proves there is no drift.
- Add behavior to an existing resource test when it covers the same flow. Do not create an isolated test only for one field without a reason.
- Put new resource and data source acceptance tests under `akeyless/tests/`, in the established test package for the required Gateway dependency. Do not add standalone acceptance tests beside provider source files. Unit tests of unexported functions stay beside the source (for example `akeyless/retry_test.go`).
- A skipped integration test needs: a clear external dependency, evidence it passed at least once, and a tracked condition for re-enabling it.

## CI and release changes

- Scripts and tooling in this repo are written in Go or shell only. Flag a script in another language (for example JavaScript/Node or Python): it adds a runtime the team does not maintain.
- Bump the `version` file only when the provider logic changes. A merge to `master` tags and publishes a release only when the version is new (`merge_main.yaml` → `release.yaml`), and the version check fails when provider files changed but the version did not. Flag a provider change without a bump, and a bump in a PR that changes only CI, scripts, tests or docs.
- A workflow that edits published GitHub releases must:
  - not move the Latest label (pass `make_latest: 'legacy'` to `updateRelease`)
  - not run on its own on merge or after every release; prefer a manual `workflow_dispatch` run
  - support a dry run, reviewed by someone before the real run
- Workflows: least `permissions` per job, actions pinned to a commit SHA, `persist-credentials: false` when the job does not push, and no secrets passed to steps that do not need them.
- Release notes on GitHub are generated from commits. The customer-facing changelog is rewritten by the PM in #next-terraform-release and published at changelog.akeyless.io/terraform. Ask which one a release-notes change is meant for.

## Validation

Use checks that do not modify the working tree unless the user asked for formatting:

```bash
gofmt -d <touched-go-files>
go test ./... -run '^$'
git diff --check
```

Run focused acceptance tests when the local Gateway and credentials are available. State clearly when a test was skipped rather than passed.

## Report format

```markdown
## Review: <scope>

### Blocking
- `<file>:<line>` — <problem and user impact>
  - Evidence: <code path or test result>
  - Fix: <specific correction>

### Major
...

### Passed checks
- <commands and results>

### Open questions
- <only decisions that need product or API-owner input>
```

If there are no findings, say so and list the validation performed.
