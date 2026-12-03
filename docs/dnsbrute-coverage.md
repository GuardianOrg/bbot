# Ranked DNS coverage receipt

`dnsbrute` writes `coverage_file` atomically during and after a scan. The same JSON can be supplied as `resume_file` when the ordered wordlist SHA-256 matches. `resume_only` restricts work to named parents.

For each parent, `parents[parent]` remains `[covered, limit, wildcard_limited]`. `covered` is the strict prefix whose A and AAAA queries received DNS answers. The `sparse[parent]` object adds `frontier` and `holes`. All indices are zero-based positions in the ordered wordlist; `frontier` is the exclusive end of completed A and AAAA submissions, and `holes` is a sorted list of unanswered word indices below it. The invariant is `covered == (holes[0] if holes else frontier)`. An unanswered query, including SERVFAIL or a transport timeout, remains a hole; it is never evidence that the hostname is absent.

On resume, each hole is retried once, then the suffix `[frontier, limit)` is scanned. A legacy receipt without `sparse` resumes from `covered`. A mismatched wordlist starts at zero. Wildcard-limited parents remain marked in `parents`; wildcard probing does not clear a prior hole.

The receipt holds at most 64 holes per parent and 4096 per scan. If either cap would be exceeded, the parent stops without advancing its frontier, and its name appears in `sparse_overflow`. Consumers must treat any nonempty `sparse_overflow` as incomplete coverage and refuse a complete result. A receipt with overflow cannot be resumed as a valid sparse cursor.
