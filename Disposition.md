\newpage
\section*{Disposition}
\begin{itemize}
    \item What is the BPF technology and why is it interesting?
    \item How can BPF programs serve as a linux security module?(*)
    \subitem How an BPF programs support solutions to a multitude of security challenges?
    \item Suite of BPF Patterns - Demonstrate what eBPF can be used for. Explanation of the function of each pattern, and discuss their pros and cons.
    \subitem Pattern 1: Get Syscall
    \subitem Pattern 2: Firewall/Package analyser. 
    \subitem Pattern 3: Probe user-space application functions
    \subitem Pattern 4-8: ...
    \item Use-cases
    \subitem Use-case: Live-patching the kernel: Server with DirtyPipe vulnerability.
    \subitem Use-case: Live-patching shared library: Server with Heartbleed 
    \subitem Use-case: Access policy: Restrict Zoom application access to specifed directories
    \item Discussion on complications in abstracting the BPF programs to a functional language.
    \subitem Use the poc's as a starting point for elements to consider?
    \item Conclusion
\end{itemize}