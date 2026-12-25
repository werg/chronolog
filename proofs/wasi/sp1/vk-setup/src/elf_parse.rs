//! RV64IM ELF decoding and instruction transpilation matching SP1 Hypercube v6.10.0
//! (`sp1-core-executor/src/disassembler/{elf.rs,rrs.rs}` + `program.rs`).

use core::ffi::CStr;
use elf::{
    abi::{EM_RISCV, ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD, PT_NOTE},
    endian::LittleEndian,
    file::Class,
    segment::ProgramHeader,
    ElfBytes,
};
use hashbrown::HashMap;
use rrs_lib::{
    instruction_formats::{
        BType, IType, ITypeCSR, ITypeShamt, ITypeShamtW, JType, RType, SType, UType,
    },
    process_instruction, InstructionProcessor,
};
use sp1_primitives::consts::{
    INSTRUCTION_WORD_SIZE, MAXIMUM_MEMORY_SIZE, NOTE_DESC_HEADER, NOTE_DESC_SIZE,
    NOTE_UNTRUSTED_PROGRAM_ENABLED, PAGE_SIZE, PF_UNTRUSTED, STACK_TOP,
};

pub const MAX_PROGRAM_INSTRUCTIONS: usize = 1 << 22;

#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Opcode {
    ADD = 0,
    ADDI = 1,
    SUB = 2,
    XOR = 3,
    OR = 4,
    AND = 5,
    SLL = 6,
    SRL = 7,
    SRA = 8,
    SLT = 9,
    SLTU = 10,
    MUL = 11,
    MULH = 12,
    MULHU = 13,
    MULHSU = 14,
    DIV = 15,
    DIVU = 16,
    REM = 17,
    REMU = 18,
    ADDW = 19,
    SUBW = 20,
    SLLW = 21,
    SRLW = 22,
    SRAW = 23,
    MULW = 24,
    DIVW = 25,
    DIVUW = 26,
    REMW = 27,
    REMUW = 28,
    LB = 29,
    LH = 30,
    LW = 31,
    LBU = 32,
    LHU = 33,
    LWU = 34,
    LD = 35,
    SB = 36,
    SH = 37,
    SW = 38,
    SD = 39,
    BEQ = 40,
    BNE = 41,
    BLT = 42,
    BGE = 43,
    BLTU = 44,
    BGEU = 45,
    JAL = 46,
    JALR = 47,
    AUIPC = 48,
    LUI = 49,
    ECALL = 50,
    EBREAK = 51,
    UNIMP = 52,
}

#[derive(Debug, Clone, Copy)]
pub struct Instruction {
    pub opcode: Opcode,
    pub op_a: u8,
    pub op_b: u64,
    pub op_c: u64,
    pub imm_b: bool,
    pub imm_c: bool,
}

impl Instruction {
    #[inline]
    pub const fn new(
        opcode: Opcode,
        op_a: u8,
        op_b: u64,
        op_c: u64,
        imm_b: bool,
        imm_c: bool,
    ) -> Self {
        Self { opcode, op_a, op_b, op_c, imm_b, imm_c }
    }

    const fn from_r_type(opcode: Opcode, d: &RType) -> Self {
        Self::new(opcode, d.rd as u8, d.rs1, d.rs2, false, false)
    }

    const fn from_i_type(opcode: Opcode, d: &IType) -> Self {
        Self::new(opcode, d.rd as u8, d.rs1, d.imm as u64, false, true)
    }

    const fn from_i_type_shamt(opcode: Opcode, d: &ITypeShamt) -> Self {
        Self::new(opcode, d.rd as u8, d.rs1, d.shamt, false, true)
    }

    const fn from_i_type_shamt_w(opcode: Opcode, d: &ITypeShamtW) -> Self {
        Self::new(opcode, d.rd as u8, d.rs1, d.shamt, false, true)
    }

    const fn from_s_type(opcode: Opcode, d: &SType) -> Self {
        Self::new(opcode, d.rs2 as u8, d.rs1, d.imm as u64, false, true)
    }

    const fn from_b_type(opcode: Opcode, d: &BType) -> Self {
        Self::new(opcode, d.rs1 as u8, d.rs2, d.imm as u64, false, true)
    }

    const fn from_u_type(opcode: Opcode, d: &UType) -> Self {
        Self::new(opcode, d.rd as u8, d.imm, d.imm, true, true)
    }

    const fn unimp() -> Self {
        Self::new(Opcode::UNIMP, 0, 0, 0, true, true)
    }
}

struct InstructionTranspiler;

impl InstructionProcessor for InstructionTranspiler {
    type InstructionResult = Instruction;

    fn process_add(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::ADD, &d) }
    fn process_addi(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::ADDI, &d) }
    fn process_sub(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::SUB, &d) }
    fn process_xor(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::XOR, &d) }
    fn process_xori(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::XOR, &d) }
    fn process_or(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::OR, &d) }
    fn process_ori(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::OR, &d) }
    fn process_and(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::AND, &d) }
    fn process_andi(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::AND, &d) }
    fn process_sll(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::SLL, &d) }
    fn process_slli(&mut self, d: ITypeShamt) -> Instruction { Instruction::from_i_type_shamt(Opcode::SLL, &d) }
    fn process_srl(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::SRL, &d) }
    fn process_srli(&mut self, d: ITypeShamt) -> Instruction { Instruction::from_i_type_shamt(Opcode::SRL, &d) }
    fn process_sra(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::SRA, &d) }
    fn process_srai(&mut self, d: ITypeShamt) -> Instruction { Instruction::from_i_type_shamt(Opcode::SRA, &d) }
    fn process_slt(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::SLT, &d) }
    fn process_slti(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::SLT, &d) }
    fn process_sltu(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::SLTU, &d) }
    fn process_sltui(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::SLTU, &d) }
    fn process_lb(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::LB, &d) }
    fn process_lh(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::LH, &d) }
    fn process_lw(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::LW, &d) }
    fn process_lbu(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::LBU, &d) }
    fn process_lhu(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::LHU, &d) }
    fn process_sb(&mut self, d: SType) -> Instruction { Instruction::from_s_type(Opcode::SB, &d) }
    fn process_sh(&mut self, d: SType) -> Instruction { Instruction::from_s_type(Opcode::SH, &d) }
    fn process_sw(&mut self, d: SType) -> Instruction { Instruction::from_s_type(Opcode::SW, &d) }
    fn process_beq(&mut self, d: BType) -> Instruction { Instruction::from_b_type(Opcode::BEQ, &d) }
    fn process_bne(&mut self, d: BType) -> Instruction { Instruction::from_b_type(Opcode::BNE, &d) }
    fn process_blt(&mut self, d: BType) -> Instruction { Instruction::from_b_type(Opcode::BLT, &d) }
    fn process_bge(&mut self, d: BType) -> Instruction { Instruction::from_b_type(Opcode::BGE, &d) }
    fn process_bltu(&mut self, d: BType) -> Instruction { Instruction::from_b_type(Opcode::BLTU, &d) }
    fn process_bgeu(&mut self, d: BType) -> Instruction { Instruction::from_b_type(Opcode::BGEU, &d) }

    fn process_jal(&mut self, d: JType) -> Instruction {
        Instruction::new(Opcode::JAL, d.rd as u8, d.imm as u64, 0, true, true)
    }

    fn process_jalr(&mut self, d: IType) -> Instruction {
        Instruction::new(Opcode::JALR, d.rd as u8, d.rs1, d.imm as u64, false, true)
    }

    fn process_lui(&mut self, d: UType) -> Instruction { Instruction::from_u_type(Opcode::LUI, &d) }
    fn process_auipc(&mut self, d: UType) -> Instruction { Instruction::from_u_type(Opcode::AUIPC, &d) }

    fn process_ecall(&mut self) -> Instruction {
        // Register::X5 = 5, Register::X10 = 10, Register::X11 = 11
        Instruction::new(Opcode::ECALL, 5, 10, 11, false, false)
    }

    fn process_ebreak(&mut self) -> Instruction {
        Instruction::new(Opcode::EBREAK, 0, 0, 0, false, false)
    }

    fn process_mul(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::MUL, &d) }
    fn process_mulh(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::MULH, &d) }
    fn process_mulhu(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::MULHU, &d) }
    fn process_mulhsu(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::MULHSU, &d) }
    fn process_div(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::DIV, &d) }
    fn process_divu(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::DIVU, &d) }
    fn process_rem(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::REM, &d) }
    fn process_remu(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::REMU, &d) }

    fn process_csrrc(&mut self, _: ITypeCSR) -> Instruction { Instruction::unimp() }
    fn process_csrrci(&mut self, _: ITypeCSR) -> Instruction { Instruction::unimp() }
    fn process_csrrs(&mut self, _: ITypeCSR) -> Instruction { Instruction::unimp() }
    fn process_csrrsi(&mut self, _: ITypeCSR) -> Instruction { Instruction::unimp() }
    fn process_csrrw(&mut self, _: ITypeCSR) -> Instruction { Instruction::unimp() }
    fn process_csrrwi(&mut self, _: ITypeCSR) -> Instruction { Instruction::unimp() }
    fn process_fence(&mut self, _: IType) -> Instruction { Instruction::unimp() }
    fn process_mret(&mut self) -> Instruction { Instruction::unimp() }
    fn process_wfi(&mut self) -> Instruction { Instruction::unimp() }

    // RV64I
    fn process_addw(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::ADDW, &d) }
    fn process_subw(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::SUBW, &d) }
    fn process_sllw(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::SLLW, &d) }
    fn process_srlw(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::SRLW, &d) }
    fn process_sraw(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::SRAW, &d) }
    fn process_addiw(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::ADDW, &d) }
    fn process_slliw(&mut self, d: ITypeShamtW) -> Instruction { Instruction::from_i_type_shamt_w(Opcode::SLLW, &d) }
    fn process_srliw(&mut self, d: ITypeShamtW) -> Instruction { Instruction::from_i_type_shamt_w(Opcode::SRLW, &d) }
    fn process_sraiw(&mut self, d: ITypeShamtW) -> Instruction { Instruction::from_i_type_shamt_w(Opcode::SRAW, &d) }
    fn process_lwu(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::LWU, &d) }
    fn process_ld(&mut self, d: IType) -> Instruction { Instruction::from_i_type(Opcode::LD, &d) }
    fn process_sd(&mut self, d: SType) -> Instruction { Instruction::from_s_type(Opcode::SD, &d) }

    // RV64M
    fn process_mulw(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::MULW, &d) }
    fn process_divw(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::DIVW, &d) }
    fn process_divuw(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::DIVUW, &d) }
    fn process_remw(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::REMW, &d) }
    fn process_remuw(&mut self, d: RType) -> Instruction { Instruction::from_r_type(Opcode::REMUW, &d) }
}

pub struct ParsedProgram {
    pub instructions: Vec<Instruction>,
    pub pc_start_abs: u64,
    pub pc_base: u64,
    pub memory_image: HashMap<u64, u64>,
    pub page_prot_image: HashMap<u64, u8>,
    pub enable_untrusted_programs: bool,
}

impl ParsedProgram {
    pub fn from_elf(input: &[u8]) -> Result<Self, String> {
        let mut memory_image: HashMap<u64, u64> = HashMap::new();
        let mut page_prot_image: HashMap<u64, u8> = HashMap::new();

        let elf = ElfBytes::<LittleEndian>::minimal_parse(input)
            .map_err(|e| format!("ELF parse error: {e}"))?;

        if elf.ehdr.class != Class::ELF32 && elf.ehdr.class != Class::ELF64 {
            return Err("must be a 32-bit or 64-bit elf".into());
        }
        if elf.ehdr.e_machine != EM_RISCV {
            return Err("must be a riscv machine".into());
        }
        if elf.ehdr.e_type != ET_EXEC {
            return Err("must be executable".into());
        }

        let entry = elf.ehdr.e_entry;
        if entry == MAXIMUM_MEMORY_SIZE || entry % 4 != 0 {
            return Err(format!("invalid entrypoint: {entry}"));
        }

        let segments = elf.segments().ok_or_else(|| "failed to get segments".to_string())?;
        if segments.len() > 256 {
            return Err("too many program headers".into());
        }

        let mut raw_instructions: Vec<u32> = Vec::new();
        let mut base_address: Option<u64> = None;
        let mut prev_segment_end_addr: Option<u64> = None;
        let mut untrusted_memory: Option<(u64, u64)> = None;

        for segment in segments.iter() {
            if segment.p_type == PT_LOAD {
                prev_segment_end_addr = process_load_segment(
                    &segment,
                    input,
                    &mut raw_instructions,
                    &mut base_address,
                    &mut memory_image,
                    &mut page_prot_image,
                    prev_segment_end_addr,
                )?;
            }
            if segment.p_type == PT_NOTE && untrusted_memory.is_none() {
                untrusted_memory = process_note_segment(&segment, input)?;
            }
        }

        let pc_base = base_address.ok_or_else(|| "no executable (PF_X) segments found".to_string())?;
        if pc_base < 32 {
            return Err("elf with pc_base < 32 is not supported".into());
        }
        if pc_base % 4 != 0 {
            return Err("elf with pc_base not a multiple of 4 is not supported".into());
        }
        if raw_instructions.is_empty() || raw_instructions.len() > MAX_PROGRAM_INSTRUCTIONS {
            return Err("invalid number of instructions".into());
        }

        let mut transpiler = InstructionTranspiler;
        let mut instructions = Vec::with_capacity(raw_instructions.len());
        for &word in &raw_instructions {
            let instr = process_instruction(&mut transpiler, word)
                .ok_or_else(|| format!("cannot decode RV64IM instruction: 0x{word:08x}"))?;
            instructions.push(instr);
        }

        // Verify maximum PC fits in 48 bits as required by ProgramChip.
        let padded_rows = instructions.len().next_multiple_of(32).max(16);
        let max_pc = pc_base
            .checked_add((padded_rows as u64) * 4)
            .ok_or_else(|| "program pc overflow".to_string())?;
        if max_pc >= (1u64 << 48) {
            return Err("program pc exceeds 48-bit address space".into());
        }

        Ok(Self {
            instructions,
            pc_start_abs: entry,
            pc_base,
            memory_image,
            page_prot_image,
            enable_untrusted_programs: untrusted_memory.is_some(),
        })
    }
}

fn process_load_segment(
    segment: &ProgramHeader,
    input: &[u8],
    instructions: &mut Vec<u32>,
    base_address: &mut Option<u64>,
    image: &mut HashMap<u64, u64>,
    page_prot_image: &mut HashMap<u64, u8>,
    prev_segment_end_addr: Option<u64>,
) -> Result<Option<u64>, String> {
    let file_size = segment.p_filesz;
    if file_size == MAXIMUM_MEMORY_SIZE {
        return Err("invalid segment file_size".into());
    }
    let mem_size = segment.p_memsz;
    if mem_size == MAXIMUM_MEMORY_SIZE {
        return Err("invalid segment mem_size".into());
    }

    let vaddr = segment.p_vaddr;
    let offset = segment.p_offset;
    let is_execute = (segment.p_flags & PF_X) != 0;
    let is_trusted = is_execute && ((segment.p_flags & PF_UNTRUSTED) == 0);

    if is_trusted && base_address.is_none() {
        *base_address = Some(vaddr);
    }

    if vaddr < STACK_TOP {
        return Err("ELF has a segment below STACK_TOP".into());
    }
    if (segment.p_flags & PF_R) == 0 {
        return Err("ELF has a segment that is not readable".into());
    }
    if (segment.p_flags & PF_X) != 0 && (segment.p_flags & PF_W) != 0 {
        return Err("ELF has a segment that is both writable and executable".into());
    }

    let step_size = INSTRUCTION_WORD_SIZE;
    if let Some(prev_last_addr) = prev_segment_end_addr {
        if prev_last_addr > vaddr {
            return Err("unsupported elf structure: segments not sorted/disjoint".into());
        }
    }

    let end = vaddr
        .checked_add(mem_size)
        .ok_or_else(|| "address overflow in segment".to_string())?;
    if vaddr % (step_size as u64) != 0 {
        return Err("segment vaddr is not aligned".into());
    }

    if is_trusted {
        let instr_len = (INSTRUCTION_WORD_SIZE as u64)
            .checked_mul(instructions.len() as u64)
            .ok_or_else(|| "instructions length overflow".to_string())?;
        let last_instruction_addr = base_address
            .unwrap()
            .checked_add(instr_len)
            .ok_or_else(|| "instruction addr overflow".to_string())?;
        if vaddr != last_instruction_addr {
            return Err("unsupported elf structure: non-contiguous executable segments".into());
        }
    }

    // Reject unreasonable BSS/mem_size expansion that could exhaust wasm32 linear memory.
    if mem_size > 128 * 1024 * 1024 {
        return Err("segment mem_size exceeds safety limit".into());
    }

    let file_end_vaddr = vaddr
        .checked_add(file_size)
        .ok_or_else(|| "segment file_size overflow".to_string())?;

    let mut addr = vaddr;
    while addr < end {
        if addr >= file_end_vaddr {
            image.entry(addr - (addr % 8)).or_insert(0);
            addr += step_size as u64;
            continue;
        }
        let mut word = 0u64;
        let rel = addr - vaddr;
        let offset_in_file = offset
            .checked_add(rel)
            .ok_or_else(|| "segment offset overflow".to_string())?;
        let bytes_to_read = (step_size as u64).min(file_size - rel);
        for i in 0..bytes_to_read {
            let file_idx = usize::try_from(
                offset_in_file
                    .checked_add(i)
                    .ok_or_else(|| "file index overflow".to_string())?,
            )
            .map_err(|_| "file index overflow".to_string())?;
            let byte = *input
                .get(file_idx)
                .ok_or_else(|| "failed to read segment offset".to_string())?;
            word |= u64::from(byte) << (8 * i);
        }
        if addr % 8 == 0 {
            image.entry(addr).and_modify(|v| *v += word).or_insert(word);
        } else {
            debug_assert_eq!(addr % 8, 4);
            image
                .entry(addr - 4)
                .and_modify(|v| *v += word << 32)
                .or_insert(word << 32);
        }
        if is_trusted {
            instructions.push(word as u32);
        }
        addr += step_size as u64;
    }

    let page_start_addr = vaddr - (vaddr % PAGE_SIZE as u64);
    let mut p = page_start_addr;
    while p < end {
        let page_idx = p / PAGE_SIZE as u64;
        page_prot_image.insert(page_idx, segment.p_flags as u8);
        p += PAGE_SIZE as u64;
    }

    Ok(Some(end))
}

fn process_note_segment(
    segment: &ProgramHeader,
    input: &[u8],
) -> Result<Option<(u64, u64)>, String> {
    let note_offset_start =
        usize::try_from(segment.p_offset).map_err(|_| "note offset overflow".to_string())?;
    let note_size =
        usize::try_from(segment.p_filesz).map_err(|_| "note size overflow".to_string())?;
    let note_end = note_offset_start
        .checked_add(note_size)
        .ok_or_else(|| "note end overflow".to_string())?;
    let note_segment = input
        .get(note_offset_start..note_end)
        .ok_or_else(|| "note segment out of bounds".to_string())?;

    let pad4 = |size: usize| (4 - (size % 4)) % 4;
    let mut off = 0usize;
    while off < note_segment.len() {
        if off + 12 > note_segment.len() {
            return Err("truncated ELF note header".into());
        }
        let name_size = u32::from_le_bytes(note_segment[off..off + 4].try_into().unwrap()) as usize;
        let desc_size =
            u32::from_le_bytes(note_segment[off + 4..off + 8].try_into().unwrap()) as usize;
        let note_type = u32::from_le_bytes(note_segment[off + 8..off + 12].try_into().unwrap());
        off += 12;

        let name_end = off.checked_add(name_size).ok_or_else(|| "note name overflow".to_string())?;
        let name_slice = note_segment
            .get(off..name_end)
            .ok_or_else(|| "truncated ELF note name".to_string())?;
        let name = if name_slice.contains(&0) {
            CStr::from_bytes_until_nul(name_slice)
                .map_err(|_| "invalid note cstr".to_string())?
                .to_str()
                .map_err(|_| "invalid utf8 note name".to_string())?
        } else {
            core::str::from_utf8(name_slice).map_err(|_| "invalid utf8 note name".to_string())?
        };
        off = name_end
            .checked_add(pad4(name_size))
            .ok_or_else(|| "note name pad overflow".to_string())?;

        let desc_end = off.checked_add(desc_size).ok_or_else(|| "note desc overflow".to_string())?;
        let desc_bytes = note_segment
            .get(off..desc_end)
            .ok_or_else(|| "truncated ELF note desc".to_string())?;
        off = desc_end
            .checked_add(pad4(desc_size))
            .ok_or_else(|| "note desc pad overflow".to_string())?;

        if name == "SUCCINCT"
            && note_type == NOTE_UNTRUSTED_PROGRAM_ENABLED
            && desc_bytes.len() == NOTE_DESC_SIZE
            && desc_bytes[0..4] == NOTE_DESC_HEADER
        {
            let heap_start = u64::from_le_bytes(desc_bytes[4..12].try_into().unwrap());
            let heap_end = u64::from_le_bytes(desc_bytes[12..20].try_into().unwrap());
            if heap_end <= heap_start {
                return Err("invalid untrusted heap range in ELF note".into());
            }
            return Ok(Some((heap_start, heap_end)));
        }
    }
    Ok(None)
}
