# Web3 advice

The more milestones your team completes, the more competitive your submission will be. If you are unsure where to start, we recommend that teams begin in order:

    1. Block/header data structures and serialization
    2. State data structures and serialization
    3. In-memory DB and Merklization
    4. Non-PVM block execution/state-transition
    5. PVM instancing, execution and host-functions
    6. Block-import tests

# Disclaimers
1. trie.py inspired from jamtestvectors/trie/merkle.py
2. using jamdot's bandersnatch vrf.

# TODO
1. Some errors (not present in test vectors) in Safrole remain unhandled
2. Move spec_globals out of header_codec
4. Many of the inputs to STF components need to be readonly e.g. accumulation_queue and accumulation_history in reports_stf
5. Make state and general merklization iterative to prevent future recursion depth problems?
6. Separate error checking logic in the total STF so that errors are detected before state is mutated.
7. Memory writing can be optimized by paging.

# Queries
1. Shouldn't the case of account service id not found be handled in stf/preimage vectors?

# Knowledge bucket list
1. What are the shlo and shar PVM commands?

# PVM harness gate
1. X Break the import cycle — delete pvm.py:5. from jam_impl.pvm_instruction_definitions import jump is dead (nothing else in pvm.py uses the name), and it's the only pvm→defs edge; defs already imports its helpers from pvm. Removing it one-directionalizes the tree, and the harness's try-import (:90-94) then binds your real Code/Memory instead of the local shims.
2. X Fix mapping opcode 40 → defs.jump. mapping.py:76 currently maps it to pvm's branch (3 params) while the ONE_OFFSET dispatch calls instr_method(i, imm) — 2 args. The program's very first instruction is opcode 40 (your mask-anchor test asserts c[0] = 0x28), so this TypeErrors immediately. defs.jump(i, imm) already has the matching 2-arg shape; check its body does the ϖ target-validity from the skill's pvm-basic-blocks.md.
3. X Complete the mapping table to real 2-tuples. Opcodes 100-111, 120-161, 170-175, 180 hold bare (InstructionTypes.X,) — the dispatch unpack :110 does instr_type, instr_method = … → ValueError on the first TWO_REGS opcode. 100-111 is wireable today from existing defs; the rest after item 5.
4. X jump_ind special-case (:160-161) — currently hands the handler only (registers[reg_addr], imm); target validation needs the jump table and ϖ (your dynamic_jump at pvm.py:329 has the right 0.7.2 semantics — halt sentinel 2^32−2^16, panic on invalid targets). Extend the special case to pass them; verify defs.jump_ind's body expectations while there.
5. X Rewrite basic_block_and_termination_indices to GP 0.7.2's ϖ. Two bugs: TERMINATION_OPCODE_NUMBERS (pvm.py:14) holds 6 of the 22 T-members (missing 81-90 and 170-175), and the formula itself has the TODO at :40-41 referencing a dead INSTRUCTION_TABLE name. The correct formula (block starts = {0} ∪ successors of T-opcodes, ∩ valid starts) is in the jam-gp-reading skill's pvm-basic-blocks.md verbatim. Consumers: dynamic_jump validation and (optionally) block gas.
6. X Control flow: the tail at :270 clobbers ı. i = i + 1 + skip_length runs unconditionally after handler calls that returned a new ı — so jump/branch/load_imm_jump_ind re-programming is thrown away. Restructure so counter-programming instructions' returned ı survives; everything else keeps the auto-advance. Along with this, pick the step's return contract — the GP's (ε, ı′, g′) shape vs. a reason string; the harness contract you're feeding is (exit, gas_used, host_calls, r7_final).
7. X The access gate — your Memory comment already specs it (all-or-nothing over the instruction's inspection+mutation subscripts; panic when min below 2^16, else fault with the lowest inaccessible page, state unchanged). Implement it around all memory-touching handlers; while there, fix the comment's cite — it says 0.8.0 pvm.tex:168-178, the 0.7.2 rule is :137-145 (same shape).
8. **Host-call seam (minimal — this is not the host-function phase yet).** ONE_IMM at :115-117 is a pass. For the harness gates you need only: ecalli charges the fee (10; transfer 10+r9; log free in this bundle — rules at harness :40-44 and HostDispatch), records (id, name) in order, and continues. Real host-call semantics (gas/fetch/lookup/read/write/info, bless/assign/designate/…) are exactly your next phase and the harness never checks them — the HostDispatch class is the seam to hang them on later.
9. Rewrite invoke_pvm (:374-387) — currently structurally broken: it does out.result on values that are None or the string "err", recurses passing out as the program bytes slot, and names an undefined out_of_gas. Replace with the Ψ loop: step while continue, oog when gas runs out, halt → return r7, panic/fault propagate, collect host calls.
