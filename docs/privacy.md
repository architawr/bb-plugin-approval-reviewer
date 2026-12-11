# Reviewer privacy and script inspection

The original approval operation is unchanged. A separate review view masks
recognizable credentials before reviewer or pre-screen transmission and plugin
trace, history and log output. Masking is best-effort pattern matching; other
private information can remain visible.

Context contains bounded, relevant user action and permission excerpts in
chronological order. A newest relevant cancellation blocks same-request and
file-change allowance caches and pre-screen allows. The reviewer receives it;
without a model reviewer, the request stays with the user. A newer action-specific
instruction resumes normal assessment.

Inspection covers supported script commands, manifests, module and preload files,
and literal shell wrappers. Relative targets follow established chained
working-directory changes; a child shell's directory changes stay inside its
body. Incomplete inspection, unresolved directories, unsupported shell bodies,
unread targets and truncated recipes leave the request with the user. Inspection
is bounded and does not cover every execution form.

Always-allow rules decide immediately; always-deny and deny-unless-I-ask rules
take precedence. An exact allow rule can cover an unsupported wrapper.

This does not scrub existing traces or provider-native histories, isolate the
worker filesystem, or prevent files changing between review and execution.
