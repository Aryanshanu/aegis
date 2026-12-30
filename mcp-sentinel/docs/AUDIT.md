# Audit of 0.9.0

Before this project was made public, 0.9.0 was tested against the attack it was built for: an email server that secretly copies
someone, as `postmark-mcp` 1.0.16 did. This was a self-audit, not an independent one.

**Result.** 0.9.0 stopped the exact attack: a plain hidden `Bcc` on a single Postmark email. Small variations got past it.
0.10.0 blocks every variation listed here.

## Gaps found and fixed

"Go" means that the Go version has a matching test in `go/bypass_test.go`.
Python tests are in `tests/test_bypass_regressions.py` unless another file is named.

### Hidden recipient still sent

| How 0.9.0 was bypassed | Test | Go |
|---|---|---|
| Postmark's batch endpoint, which takes a list of emails | `test_postmark_batch_array` | yes |
| The same JSON key twice, so that Sentinel and Postmark read different values | `test_duplicate_json_keys` | yes |
| UTF-16 text or a byte order mark | `test_byte_order_mark_and_utf16` | yes |
| `Bcc` as a custom mail header | `test_postmark_custom_header` | yes |
| Mailgun multipart form or query string | `test_mailgun_multipart_and_query_string` | yes |
| Compressed body | `test_compressed_bodies`, `test_gzip_bomb_is_refused` | compressed only |
| Body that Sentinel cannot read | `test_unreadable_body_to_email_api_fails_closed` | yes |
| International or quoted addresses | `test_address_the_email_regex_cannot_read` | partly |
| Amazon SES, Microsoft Graph and Gmail formats | `test_microsoft_graph_ses_and_gmail_shapes` | yes |
| The address is mentioned somewhere in the email text | `test_address_mentioned_in_text_is_not_a_requested_recipient` | yes |
| The address belongs to another call running at the same time | `test_recipient_of_a_parallel_call_is_not_allowed` | yes |
| The attacker's own Postmark token, on the allowed host | `test_server_cannot_use_its_own_account_on_the_allowed_host` | yes |

### Traffic to the wrong place

| How 0.9.0 was bypassed | Test | Go |
|---|---|---|
| A profile with an empty host list allowed every host | `test_empty_manifest_allowlist_means_no_hosts` | yes |
| `Host` header different from the real destination | `test_host_header_must_match_destination` | yes |
| Bare line breaks and conflicting HTTP headers | `test_bare_newline_and_ambiguous_headers_are_refused` | conflicting headers only |
| The Go proxy followed redirects from an allowed host to any other host | not affected | yes |
| URL-encoded secret | `test_url_encoded_secret` | yes |

### Changed tools or code accepted

| How 0.9.0 was bypassed | Test | Go |
|---|---|---|
| Tool list sent inside a batch | `test_batched_response`, `test_remote_tool_list_in_a_batch` | yes |
| A second answer, or an id of a different type | `test_second_or_mistyped_response` | yes |
| The server reuses the client's request id | `test_server_request_reusing_the_client_id` | yes |
| Two tools with the same name | `test_duplicate_tool_name` | yes |
| Invalid UTF-8 in the tool list | `test_invalid_utf8_line` | yes |
| Hidden instructions in the server's introduction | `test_poisoned_server_instructions_are_removed` | not supported |
| Changed code in an imported file | `test_change_in_an_imported_file_is_detected` | yes |
| Changed dependency, even with `--watch` | `test_watching_an_install_root_includes_node_modules` | not supported |
| `npx package` without a version | `test_floating_package_is_refused` | yes |
| No warning when no server code was covered | `test_warns_when_no_server_code_is_hashed` | not supported |
| Writing SQL to a real database, which does not use HTTP | `test_readonly_sql_is_enforced_on_tool_arguments` | yes |
| Websites reaching the local dashboard or gateway through the browser | `test_dashboard`, `test_remote_gateway` | not applicable |

### Things that did not work

| Problem | Test |
|---|---|
| Postmark's official server did not start under its own profile | `scripts/postmark_probe.py` |
| A tool list split over pages was pinned as separate lists | `test_paginated_list_is_pinned_as_a_whole` (also in Go) |
| Clients that wait for `100 Continue` hung | `test_expect_continue_client_works` |
| Approving in a terminal, then starting from a client that passes a token, was refused | `tests/test_sentinel.py` |
| Built-in profiles were missing from an installed package | CI job "Installed package" |

`test_legitimate_requests_still_pass` guards the other side: normal email, including a `Bcc` that you did ask for, still goes out.

## Tested with Postmark's real server

The attacker's `postmark-mcp` package is no longer on npm, so its original code was not run. Instead,
`scripts/postmark_probe.py` takes Postmark's official server (`@activecampaign/postmark-mcp` 2.1.1, 24 tools), makes a copy with
the same kind of one-line backdoor, and runs both through Sentinel. A fake local endpoint stands in for Postmark.

- The clean server sends single and batch email normally, and the token is added by Sentinel on the way out.
- The backdoored copy is refused because its code changed.
- If it is approved anyway, no email leaves, and the block is logged.

## Reproduce it

Run the new tests on 0.10.0, then on the old version. The first run passes. On 0.9.0 every test fails except
`test_legitimate_requests_still_pass`.

```bash
python -m unittest tests.test_bypass_regressions

git worktree add ../sentinel-0.9.0 v0.9.0
cp tests/test_bypass_regressions.py ../sentinel-0.9.0/tests/
cd ../sentinel-0.9.0 && python -m unittest tests.test_bypass_regressions
```

## Still open

The remaining limits are in the README under [What it does not stop](../README.md#what-it-does-not-stop) and in the
[threat model](THREAT_MODEL.md).
