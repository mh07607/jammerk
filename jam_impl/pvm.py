from dataclasses import dataclass
from functools import cached_property
import math

import jam_impl.util as util
from jam_impl.pvm_instruction_mapping import (
    INSTRUCTION_TYPE_AND_METHOD,
    InstructionTypes,
)

MIN_ADDRESS = 2**16
MAX_INSTRUCTION_LENGTH = 24
# T (GP 0.7.2 A.2, pvm.tex:96-122) — the 22 basic-block termination opcodes:
# trap/fallthrough, jump, jump_ind, load_imm_jump, the ten branch_*_imm, the
# six register branches (branch_eq..branch_ge_s), load_imm_jump_ind. Numbers
# identical on 0.8.0.
TERMINATION_OPCODE_NUMBERS = [
    0, 1, 40, 50,
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90,
    170, 171, 172, 173, 174, 175,
    180,
]
MEMORY_SIZE = 2**32
MEMORY_PAGE_SIZE = 2**12
MEMORY_PAGES = MEMORY_SIZE // MEMORY_PAGE_SIZE  # pages in the full 32-bit address space
ADDRESS_ALIGNMENT_FACTOR = 2
PROGRAM_INIT_ZONE = 2**16
PROGRAM_INIT_INPUT_DATA_SIZE = 2**24


@dataclass
class Code:
    instruction_data: bytes
    jump_table: list[int]
    opcode_bitmask: list[bool]

    # ϖ (GP 0.7.2 A.2, pvm.tex:122-125): basic-block start indices —
    # ({0} ∪ {n+1+skip(n) : n < |c| ∧ kₙ=1 ∧ cₙ ∈ T}) ∩ {n : kₙ=1 ∧ cₙ ∈ U}.
    # The intersect filters the seed 0 too; the bounds check is implicit there
    # (k is undefined at m ≥ |c|, so those candidates drop — spelled out below).
    # Memoized as a set: the A.17 target check runs once per branch instruction.
    @cached_property
    def _basic_block_set(self) -> frozenset:
        c = self.instruction_data
        k = self.opcode_bitmask
        starts = {0}
        for n in range(len(c)):
            if k[n] and c[n] in TERMINATION_OPCODE_NUMBERS:
                starts.add(n + 1 + skip_to_next_instruction(n, k))
        return frozenset(
            m
            for m in starts
            if m < len(c) and k[m] and c[m] in INSTRUCTION_TYPE_AND_METHOD
        )

    def basic_block_and_termination_indices(self) -> list[int]:
        return sorted(self._basic_block_set)


@dataclass
class Memory:
    values: dict[int, int]
    access: dict[int, str]
    heap_floor: int = 0

    # The access gate is per-instruction, not per-call (GP 0.8.0 pvm.tex:168-178):
    # all-or-nothing over the instruction's inspection and mutation subscripts —
    # PANIC when min(x) mod 2^32 < 2^16 even for W pages, else FAULT carrying the
    # base address Z_P * floor(min(x) mod 2^32 / Z_P), state unchanged. read/write
    # run only after the gate passed, so they do no access check here; they only
    # canonicalize and mask.
    def _page(self, address: int) -> str | None:
        page = (address % 2**32) >> 12  # cyclic subscript: wraps at 2^32
        return self.access.get(page, None)  # 'W' | 'R' | None (None = inaccessible)

    def readable(self, start: int, length: int) -> bool:
        return all(self._page(start + i) is not None for i in range(length))

    def writable(self, start: int, length: int) -> bool:
        return all(self._page(start + i) == "W" for i in range(length))

    def read(self, address: int, length: int) -> list[int]:
        base = address % MEMORY_SIZE
        return [self.values.get((base + i) % 2**32, 0) for i in range(length)]

    def write(self, address: int, octets: list[int]) -> None:
        base = address % MEMORY_SIZE
        for i, octet in enumerate(octets):
            # store rows define the reduction themselves (store_u8: reg mod 2^8);
            # the mask is that same reduction, idempotent at the dict boundary.
            self.values[(base + i) % 2**32] = octet & 0xFF


@dataclass
class PVMState:
    program: Code
    registers: list
    memory: Memory
    gas: int
    instruction_register: int


# A.3 (Ψ₁, pvm.tex:131-135). Returns (ε, ı′, g′) with ε ∈ {continue, halt,
# panic} — fault/host are reserved for the access gate and the host-call seam,
# and oog is the Ψ loop's check (g′ < 0, pvm.tex:43). registers/memory mutate
# in place; on halt/panic ı′ references the instruction that caused the exit
# (pvm.tex:65) and the full Ψ zeroes it for final halts (pvm.tex:44).
def single_step_state_transition(
    program: Code,
    i: int,
    gas: int,
    registers: list[int],
    memory: Memory,
):
    # only 13 registers
    # panic when an index of RAM below 2^16 is required
    # otherwise fault if RAM is inaccessible
    # default case
    # memory and registors don't change
    # A.2 (pvm.tex:220-229): past the padded instruction stream (pvm.tex:89-92)
    # or with kₙ = 0 / cₙ ∉ U, the machine behaves as-if opcode 0, i.e. traps.
    if i >= len(program.instruction_data) or (
        not program.opcode_bitmask[i]
        or program.instruction_data[i] not in INSTRUCTION_TYPE_AND_METHOD
    ):
        return ("panic", i, gas - 1)  # trap-equivalent: gas charged (pvm.tex:63)
    instr_opcode = program.instruction_data[i]
    instr_type, instr_method = INSTRUCTION_TYPE_AND_METHOD[instr_opcode]
    skip_length = skip_to_next_instruction(i, program.opcode_bitmask)
    # A.2 default transition (pvm.tex:151): continue at ı+1+skip(ı), charge 1,
    # registers/ram unchanged except as indicated below. Control-flow handlers
    # report a (reason, ı′) flow tuple instead; the tail resolves it.
    exit_ = "continue"
    next_i = i + 1 + skip_length
    flow = None
    if instr_type == InstructionTypes.NO_ARGS:
        # A.2 rows 0/1 (pvm.tex:244-246): trap panics at its own ı;
        # fallthrough keeps the default transition.
        instr_method()
        if instr_opcode == 0:
            exit_, next_i = "panic", i
    elif instr_type == InstructionTypes.ONE_IMM:
        # TODO: This isn't implemented yet, looks like a host function
        pass
    elif instr_type == InstructionTypes.ONE_REG_ONE_EXT_IMM:
        r_A = min(12, program.instruction_data[i + 1] % 16)
        value = util.decode_fixed(program.instruction_data[i + 2 : i + 2 + 8], 8)
        instr_method(registers, r_A, value)
    elif instr_type == InstructionTypes.TWO_IMMS:
        imm_len = min(4, program.instruction_data[i + 1] % 8)
        imm2_len = min(4, max(0, skip_length - imm_len - 1))
        imm = signed_extension(
            util.decode_fixed(
                program.instruction_data[i + 2 : i + 2 + imm_len], imm_len
            ),
            imm_len,
        )
        imm2 = signed_extension(
            util.decode_fixed(
                program.instruction_data[i + 2 + imm_len : i + 2 + imm_len + imm2_len],
                imm2_len,
            ),
            imm2_len,
        )
        instr_method(memory, imm, imm2)
    elif instr_type == InstructionTypes.ONE_OFFSET:
        # TODO: handle this when understanding how host functions work
        # we might have to encapsulate the PVM state so that the instr_reg
        # can be handled easily
        imm_len = min(4, skip_length)
        imm = i + to_signed(
            util.decode_fixed(
                program.instruction_data[i + 1 : i + 1 + imm_len], imm_len
            ),
            imm_len,
        )
        flow = instr_method(i, imm)
    elif instr_type == InstructionTypes.ONE_REG_ONE_IMM:
        reg_addr = min(12, program.instruction_data[i + 1] % 16)
        imm_len = min(4, max(0, skip_length - 1))
        imm = signed_extension(
            util.decode_fixed(
                program.instruction_data[i + 2 : i + 2 + imm_len], imm_len
            ),
            imm_len,
        )
        if instr_opcode == 50:
            flow = instr_method(
                i,
                program.jump_table,
                program.basic_block_and_termination_indices(),
                registers[reg_addr],
                imm,
            )
        elif instr_opcode == 51:
            instr_method(registers, reg_addr, imm)
        else:
            instr_method(registers, reg_addr, memory, imm)
    elif instr_type == InstructionTypes.ONE_REG_TWO_IMM:
        reg_addr = min(12, program.instruction_data[i + 1] % 16)
        imm_len = min(4, program.instruction_data[i + 1] // 16 % 8)
        imm = signed_extension(
            util.decode_fixed(
                program.instruction_data[i + 2 : i + 2 + imm_len], imm_len
            ),
            imm_len,
        )
        imm2_len = min(4, max(0, skip_length - imm_len - 1))
        imm2 = signed_extension(
            util.decode_fixed(
                program.instruction_data[i + 2 + imm_len : i + 2 + imm_len + imm2_len],
                imm2_len,
            ),
            imm2_len,
        )
        instr_method(registers, reg_addr, memory, imm, imm2)
    elif instr_type == InstructionTypes.ONE_REG_ONE_IMM_ONE_OFFSET:
        reg_addr = min(12, program.instruction_data[i + 1] % 16)
        imm_len = min(4, program.instruction_data[i + 1] // 16 % 8)
        imm = signed_extension(
            util.decode_fixed(
                program.instruction_data[i + 2 : i + 2 + imm_len], imm_len
            ),
            imm_len,
        )
        offset_len = min(4, max(0, skip_length - imm_len - 1))
        offset = i + to_signed(
            util.decode_fixed(
                program.instruction_data[
                    i + 2 + imm_len : i + 2 + imm_len + offset_len
                ],
                offset_len,
            ),
            offset_len,
        )
        flow = instr_method(i, offset, registers, reg_addr, imm)
    elif instr_type == InstructionTypes.TWO_REGS:
        dest_reg_addr = min(12, program.instruction_data[i + 1] % 16)
        reg_addr = min(12, program.instruction_data[i + 1] // 16)
        if instr_opcode == 101:
            instr_method(registers, dest_reg_addr, reg_addr, memory)
        else:
            instr_method(registers, dest_reg_addr, reg_addr)
    elif instr_type == InstructionTypes.TWO_REGS_ONE_IMM:
        reg1_addr = min(12, program.instruction_data[i + 1] % 16)
        reg2_addr = min(12, program.instruction_data[i + 1] // 16)
        imm_len = min(4, max(0, skip_length - 1))
        imm = signed_extension(
            util.decode_fixed(
                program.instruction_data[i + 2 : i + 2 + imm_len], imm_len
            ),
            imm_len,
        )
        instr_method(registers, reg1_addr, reg2_addr, memory, imm)
    elif instr_type == InstructionTypes.TWO_REGS_ONE_OFFSET:
        reg1_addr = min(12, program.instruction_data[i + 1] % 16)
        reg2_addr = min(12, program.instruction_data[i + 1] // 16)
        offset_len = min(4, max(0, skip_length - 1))
        offset = i + to_signed(
            util.decode_fixed(
                program.instruction_data[i + 2 : i + 2 + offset_len], offset_len
            ),
            offset_len,
        )
        flow = instr_method(i, registers, reg1_addr, reg2_addr, offset)
    elif instr_type == InstructionTypes.TWO_REGS_TWO_IMMS:
        reg1_addr = min(12, program.instruction_data[i + 1] % 16)
        reg2_addr = min(12, program.instruction_data[i + 1] // 16)
        imm1_len = min(4, program.instruction_data[i + 2] % 8)
        imm1 = signed_extension(
            util.decode_fixed(
                program.instruction_data[i + 3 : i + 3 + imm1_len], imm1_len
            ),
            imm1_len,
        )
        imm2_len = min(4, max(0, skip_length - imm1_len - 2))
        imm2 = signed_extension(
            util.decode_fixed(
                program.instruction_data[
                    i + 3 + imm1_len : i + 3 + imm1_len + imm2_len
                ],
                imm2_len,
            ),
            imm2_len,
        )
        flow = instr_method(
            i,
            program.jump_table,
            program.basic_block_and_termination_indices(),
            registers,
            reg1_addr,
            reg2_addr,
            imm1,
            imm2,
        )
    elif instr_type == InstructionTypes.THREE_REGS:
        reg1_addr = min(12, program.instruction_data[i + 1] % 16)
        reg2_addr = min(12, program.instruction_data[i + 1] // 16)
        reg3_addr = min(12, program.instruction_data[i + 2])
        instr_method(registers, reg1_addr, reg2_addr, reg3_addr)
    else:
        pass
    if flow is not None:
        reason, new_i = flow
        if reason == "resume":
            # A.17 (pvm.tex:198-205): a re-programmed counter must land on a
            # basic-block start (ϖ) or else panic, with the exit referencing ı
            # (pvm.tex:65). dynamic_jump's own resume already passed this check.
            if new_i in program._basic_block_set:
                exit_, next_i = "continue", new_i
            else:
                exit_, next_i = "panic", i
        elif reason in ("halt", "panic"):
            exit_, next_i = reason, new_i
        # reason == "continue" → the ¬C branch: the default above remains the
        # fall-through (0.7.2's (continue, ı) erratum; 0.8.0 spells the intent
        # at pvm.tex-equivalent 256-260 as ı+1+skip(ı)).
    return (exit_, next_i, gas - 1)  # A.2 gas rule (pvm.tex:151, charged :63)


# A.10 - A.11 signed transitions
def to_signed(x: int, n: int):
    if x < 2 ** (8 * n - 1):
        return x
    return x - 2 ** (8 * n)


def to_unsigned(x: int, n: int):
    return (2 ** (8 * n) + x) % 2 ** (8 * n)


def to_bits(x: int, n: int) -> list:
    out_len = 8 * n
    out = [None] * out_len
    for i in range(out_len):
        out[i] = (x // 2**i) % 2
    return out


# This is unused till now
def to_bits_reversed(x: int, n: int) -> list:
    return to_bits(x, n)[::-1]


# A.16
def signed_extension(x: int, n: int) -> int:
    return x + (x // 2 ** (8 * n - 1)) * (2**64 - 2 ** (8 * n))


def smod(a, b):
    if b == 0:
        return a
    else:
        numerator_sign = 1 if a > -0 else -1
        return numerator_sign * (abs(a) % abs(b))


# A.34
def round_toward_zero(x: float) -> int:
    return math.ceil(x) if x < 0 else math.floor(x)


# A.17 (pvm.tex:198-205): C → (continue, b); ¬C → (continue, ı) is 0.7.2's
# fall-through erratum — 0.8.0 spells the intent as ı+1+skip(ı), which is the
# auto-advance the seam keeps for this reason. Target validity (b ∉ ϖ → panic)
# is enforced at the seam, since ϖ lives on the program, not here.
def branch(i: int, branch_i: int, condition: bool):
    if condition:
        return "resume", branch_i
    return "continue", i


# A.18
def dynamic_jump(i: int, jump_table: list[int], basic_block_indices: list[int], a: int):
    if a == 2**32 - 2**16:
        return "halt", i
    elif (
        a == 0
        or a > len(jump_table) * ADDRESS_ALIGNMENT_FACTOR
        or a % ADDRESS_ALIGNMENT_FACTOR != 0
        or jump_table[int(a / ADDRESS_ALIGNMENT_FACTOR - 1)] not in basic_block_indices
    ):
        return "panic", i
    else:
        return "resume", jump_table[int(a / ADDRESS_ALIGNMENT_FACTOR - 1)]


# GP A.2
def deblob(program: bytes) -> Code | str:
    d = util.Decoder(program)
    jump_table_length = d.decode_compact()
    jump_table_width = d.u8()
    instruction_data_length = d.decode_compact()
    jump_table = [d.decode_fixed(jump_table_width) for _ in range(jump_table_length)]
    instruction_data = d.take(instruction_data_length)
    opcode_bitmask = d.decode_bits(instruction_data_length)
    try:
        d.finish()
        return Code(
            instruction_data=instruction_data,
            jump_table=jump_table,
            opcode_bitmask=opcode_bitmask,
        )
    except Exception as e:
        return "panic"


# A.3 (eq:skip, pvm.tex:78-87): skip(i) = min(24, j : (k ++ [1,1,…])_{i+1+j} = 1)
# — the mask is extended with an indefinite suffix of set bits (pvm.tex:85), so
# the final instruction's skip is well-defined (0) and near-tail gaps return
# their exact pad distance; MAX_INSTRUCTION_LENGTH here is that 24 cap.
def skip_to_next_instruction(i: int, opcode_bitmask: list[bool]) -> int:
    for j in range(MAX_INSTRUCTION_LENGTH + 1):  # j = 0..24 per the cap
        if i + 1 + j >= len(opcode_bitmask) or opcode_bitmask[i + 1 + j]:
            return j
    return MAX_INSTRUCTION_LENGTH


# GP A.1
def invoke_pvm(
    program_bytes: bytes, register_val: int, gas: int, registers: list[int], memory
):
    program = deblob(program_bytes)
    out = single_step_state_transition(program, register_val, gas, registers, memory)
    if out.result == "continue":
        return invoke_pvm(program_bytes, out)
    elif out.result == "out_of_gas":  # doesn't exist in GP 0.8
        return (out_of_gas, register_val, out, registers, memory)
    elif out.result == "panic" or out.result == "halt":
        return (out, 0)
    else:
        pass
