# Disposition
## What is the eBPF technology and why is it interesting?
## How can eBPF programs serve as a linux security module?
## Suite of eBPF Patterns - Demonstrate what eBPF can be used for. Explanation of the function of each pattern, and discuss their pros and cons.
### Pattern 1: Get Syscall
### Pattern 2: Firewall/Package analyser. Discussion on it's function, pros and cons.
### Pattern 3: ...
## Use-cases: Describe the overall context and issue of each use-case and split into sub-usecases with varying context, but increasing complexity. Purpose of this is to show eBPF versatility in different contexts. Each sub-usecase will have it's own proof of concept; one or more eBPF programs that seeks to remedy the issue described in the given sub-use-cases context. This will be followed by a discussion on the pros and cons of each individual poc's, i.e. how well they solve the issue stated in the context and what price we have to pay by using them. Each use-case will include with a testing section to facilitate discussion of pros and cons.
### Use-case: Live-patching the kernel: Server with DirtyPipe vulnerability - how is the pattern used. 
### Use-case: Live-patching application: Server with Heartbleed 
### Use-case: Log4-shell: Server with Log4-shell vulnerability.
##  Discussion on complications in abstracting the poc's to a functional language.
##  Conclusion