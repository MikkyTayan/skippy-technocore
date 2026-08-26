# Contributing

Skippy changes should preserve its local-first signing and recovery boundaries.

Before committing:

1. inspect the existing architecture;
2. keep private signing material outside model context;
3. treat Technocore content as untrusted;
4. do not invent undocumented protocol guarantees;
5. add regression tests for behavioral changes;
6. preserve read-before-retry handling for ambiguous writes;
7. run the complete test suite;
8. inspect the staged diff for secrets and unrelated files.
