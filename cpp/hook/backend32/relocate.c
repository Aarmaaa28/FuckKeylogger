/*
ARM and Thumb instruction relocation for inline hooks.
Original author: ele7enxxh
Mail: ele7enxxh@qq.com
Website: ele7enxxh.com
Modified: 2016-10-17
Created: 2015-01-17
*/

#ifdef __arm__
#include "relocate.h"
#include <stddef.h>

#define ALIGN_PC(pc)	(pc & 0xFFFFFFFC)

enum INSTRUCTION_TYPE {
	// b <label>
	B1_THUMB16,
	// b <label>
	B2_THUMB16,
	// bx pc
	BX_THUMB16,
	// add <rdn>, pc (rd != pc, rn != pc). the rewrite uses rr in place of pc;
	// if rd is also pc, the earlier change to rr can affect the instruction after the jump.
	ADD_THUMB16,
	// mov rd, pc
	MOV_THUMB16,
	// adr rd, <label>
	ADR_THUMB16,
	// ldr rt, <label>
	LDR_THUMB16,

	// cb{n}z <rn>, <label>
	CB_THUMB16,


	// blx <label>
	BLX_THUMB32,
	// bl <label>
	BL_THUMB32,
	// b.w <label>
	B1_THUMB32,
	// b.w <label>
	B2_THUMB32,
	// adr.w rd, <label>
	ADR1_THUMB32,
	// adr.w rd, <label>
	ADR2_THUMB32,
	// ldr.w rt, <label>
	LDR_THUMB32,
	// tbb [pc, rm]
	TBB_THUMB32,
	// tbh [pc, rm, lsl #1]
	TBH_THUMB32,

	// blx <label>
	BLX_ARM,
	// bl <label>
	BL_ARM,
	// bl<cond> <label>
	BCOND_BL_ARM,
	// b <label>
	B_ARM,
	// b<cond> <label>
	BCOND_ARM,
	// bx pc
	BX_ARM,
	// add rd, pc, rm (rd != pc, rm != pc). the rewrite uses rr in place of pc;
	// if rd is also pc, the earlier change to rr can affect the instruction after the jump.
	// no assembler output was found with rm also equal to pc, so that case is not handled.
	ADD_ARM,
	// adr rd, <label>
	ADR1_ARM,
	// adr rd, <label>
	ADR2_ARM,
	// mov rd, pc
	MOV_ARM,
	// ldr rt, <label>
	LDR_ARM,

	UNDEFINE,
};

static int getTypeInThumb16(uint16_t instruction)
{
	if ((instruction & 0xF000) == 0xD000 && ((instruction >> 8) & 0xFu) < 0xEu) {
		return B1_THUMB16;
	}
	if ((instruction & 0xF800) == 0xE000) {
		return B2_THUMB16;
	}
	if ((instruction & 0xFFF8) == 0x4778) {
		return BX_THUMB16;
	}
	if ((instruction & 0xFF78) == 0x4478) {
		return ADD_THUMB16;
	}
	if ((instruction & 0xFF78) == 0x4678) {
		return MOV_THUMB16;
	}
	if ((instruction & 0xF800) == 0xA000) {
		return ADR_THUMB16;
	}
	if ((instruction & 0xF800) == 0x4800) {
		return LDR_THUMB16;
	}
	if ((instruction & 0xF500) == 0xB100) {
		return CB_THUMB16;
	}
	return UNDEFINE;
}

static int getTypeInThumb32(uint32_t instruction)
{
	if ((instruction & 0xFFF0D000) == 0xF3B08000){
		// handle special control operations such as dmb.w ish before the b.w check below.
		return UNDEFINE;
	}
	if ((instruction & 0xF800D000) == 0xF000C000) {
		return BLX_THUMB32;
	}
	if ((instruction & 0xF800D000) == 0xF000D000) {
		return BL_THUMB32;
	}
	if ((instruction & 0xF800D000) == 0xF0008000) {
		return ((instruction >> 6) & 0xFu) == 0xFu ? UNDEFINE : B1_THUMB32;
	}
	if ((instruction & 0xF800D000) == 0xF0009000) {
		return B2_THUMB32;
	}
	if ((instruction & 0xFBFF0000) == 0xF2AF0000) {
		return ADR1_THUMB32;
	}
	if ((instruction & 0xFBFF0000) == 0xF20F0000) {
		return ADR2_THUMB32;
	}
	if ((instruction & 0xFF7F0000) == 0xF85F0000) {
		return LDR_THUMB32;
	}
	if ((instruction & 0xFFFF00F0) == 0xE8DF0000) {
		return TBB_THUMB32;
	}
	if ((instruction & 0xFFFF00F0) == 0xE8DF0010) {
		return TBH_THUMB32;
	}
	return UNDEFINE;
}

static int getTypeInArm(uint32_t instruction)
{
	if ((instruction & 0xFE000000) == 0xFA000000) {
		return BLX_ARM;
	}
	if ((instruction & 0xF000000) == 0xB000000) {
		uint32_t condition = instruction >> 28;
		if (condition == 0xEu) return BL_ARM;
		return condition < 0xEu ? BCOND_BL_ARM : UNDEFINE;
	}
	if ((instruction & 0xF000000) == 0xA000000) {
		uint32_t condition = instruction >> 28;
		if (condition == 0xEu) return B_ARM;
		return condition < 0xEu ? BCOND_ARM : UNDEFINE;
	}
	if ((instruction & 0xFF000FF) == 0x120001F) {
		return BX_ARM;
	}
	if ((instruction & 0x0FFF0010) == 0x008F0000) {
		return ADD_ARM;
	}
	if ((instruction & 0xFFF0000) == 0x28F0000) {
		return ADR1_ARM;
	}
	if ((instruction & 0xFFF0000) == 0x24F0000) {
		return ADR2_ARM;		
	}
	if ((instruction & 0xE5F0000) == 0x41F0000) {
		return LDR_ARM;
	}
	if ((instruction & 0xFE00FFF) == 0x1A0000F) {
		return MOV_ARM;
	}
	return UNDEFINE;
}

static int relocateInstructionInThumb16(uint32_t pc, uint16_t instruction, uint16_t *trampoline_instructions)
{
	int type;
	int offset;
	
	type = getTypeInThumb16(instruction);
	if (type == B1_THUMB16) {
		uint32_t x;
		int top_bit;
		uint32_t imm32;
		uint32_t value;
		uint32_t condition = (instruction >> 8) & 0xFu;

		x = (instruction & 0xFF) << 1;
		top_bit = x >> 8;
		imm32 = top_bit ? (x | (0xFFFFFFFF << 8)) : x;
		value = (pc + imm32) | 1u;
		// invert the condition and skip the absolute-branch island when it is not taken.
		trampoline_instructions[0] = 0xD000u | ((condition ^ 1u) << 8) | 8u;
		trampoline_instructions[1] = 0xF8DF;
		trampoline_instructions[2] = 0xF000;	// ldr.w pc, [pc]
		trampoline_instructions[3] = value & 0xFFFF;
		trampoline_instructions[4] = value >> 16;
		trampoline_instructions[5] = 0xBF00;	// keep the next instruction word-aligned.
		return 6;
	}
	if (type == B2_THUMB16 || type == BX_THUMB16) {
		uint32_t x;
		int top_bit;
		uint32_t imm32;
		uint32_t value = 0;
		int idx;
		
		idx = 0;
		if (type == B2_THUMB16) {
			x = (instruction & 0x7FF) << 1;
			top_bit = x >> 11;
			imm32 = top_bit ? (x | (0xFFFFFFFF << 11)) : x;
			value = pc + imm32;
		}
		else if (type == BX_THUMB16) {
			value = pc;
		}
		value |= 1; // set the thumb state bit.
		trampoline_instructions[idx++] = 0xF8DF;
		trampoline_instructions[idx++] = 0xF000;	// ldr.w pc, [pc]
		trampoline_instructions[idx++] = value & 0xFFFF;
		trampoline_instructions[idx++] = value >> 16;
		offset = idx;
	}
	else if (type == ADD_THUMB16) {
		int rdn;
		int r;
		
		rdn = ((instruction & 0x80) >> 4) | (instruction & 0x7);
		
		for (r = 7; ; --r) {
			if (r != rdn) {
				break;
			}
		}
		
		trampoline_instructions[0] = 0xB400 | (1 << r);	// push {rr}
		trampoline_instructions[1] = 0x4802 | (r << 8);	// ldr rr, [pc, #8]
		trampoline_instructions[2] = (instruction & 0xFF87) | (r << 3);
		trampoline_instructions[3] = 0xBC00 | (1 << r);	// pop {rr}
		trampoline_instructions[4] = 0xE002;	// b pc, #4
		trampoline_instructions[5] = 0xBF00;
		trampoline_instructions[6] = ALIGN_PC(pc) & 0xFFFF;
		trampoline_instructions[7] = ALIGN_PC(pc) >> 16;
		offset = 8;
	}
	else if (type == MOV_THUMB16 || type == ADR_THUMB16 || type == LDR_THUMB16) {
		int r;
		uint32_t value;
		
		if (type == MOV_THUMB16) {
			r = instruction & 0x7;
			value = ALIGN_PC(pc);
		}
		else if (type == ADR_THUMB16) {
			r = (instruction & 0x700) >> 8;
			value = ALIGN_PC(pc) + ((instruction & 0xFF) << 2);
		}
		else {
			r = (instruction & 0x700) >> 8;
			value = ((uint32_t *) (ALIGN_PC(pc) + ((instruction & 0xFF) << 2)))[0];
		}

		trampoline_instructions[0] = 0x4800 | (r << 8);	// ldr rd, [pc]
		trampoline_instructions[1] = 0xE001;	// b pc, #2
		trampoline_instructions[2] = value & 0xFFFF;
		trampoline_instructions[3] = value >> 16;
		offset = 4;
	}
	else if (type == CB_THUMB16) {
		uint32_t imm32;
		uint32_t value;

		imm32 = ((instruction & 0x200) >> 3) | ((instruction & 0xF8) >> 2);
		value = pc + imm32 + 1;

		trampoline_instructions[0] = instruction & 0xFD07;
		trampoline_instructions[1] = 0xE003;	// b pc, #6
		trampoline_instructions[2] = 0xF8DF;
		trampoline_instructions[3] = 0xF000;	// ldr.w pc, [pc]
		trampoline_instructions[4] = value & 0xFFFF;
		trampoline_instructions[5] = value >> 16;
		offset = 6;
	}
	else {
		trampoline_instructions[0] = instruction;
		trampoline_instructions[1] = 0xBF00;  // nop
		offset = 2;
	}
	
	return offset;
}

static int relocateInstructionInThumb32(uint32_t pc, uint16_t high_instruction, uint16_t low_instruction, uint16_t *trampoline_instructions)
{
	uint32_t instruction;
	int type;
	int idx;
	int offset;
	
	instruction = ((uint32_t) high_instruction << 16) | low_instruction;
	type = getTypeInThumb32(instruction);
	idx = 0;
	if (type == BLX_THUMB32 || type == BL_THUMB32 || type == B1_THUMB32 || type == B2_THUMB32) {
		uint32_t j1;
		uint32_t j2;
		uint32_t s;
		uint32_t i1;
		uint32_t i2;
		uint32_t x;
		uint32_t imm32;
		uint32_t value = 0;

		j1 = (low_instruction & 0x2000) >> 13;
		j2 = (low_instruction & 0x800) >> 11;
		s = (high_instruction & 0x400) >> 10;
		i1 = !(j1 ^ s);
		i2 = !(j2 ^ s);

		if (type == BLX_THUMB32 || type == BL_THUMB32) {
			trampoline_instructions[idx++] = 0xF20F;
			trampoline_instructions[idx++] = 0x0E09;	// add.w lr, pc, #9
		}
		else if (type == B1_THUMB32) {
			uint32_t condition = (high_instruction >> 6) & 0xFu;
			if (condition < 0xEu) {
				trampoline_instructions[idx++] = 0xD000u | ((condition ^ 1u) << 8) | 8u;
				trampoline_instructions[idx++] = 0xE003;	// b pc, #6
			}
		}
		trampoline_instructions[idx++] = 0xF8DF;
		trampoline_instructions[idx++] = 0xF000;	// ldr.w pc, [pc]
		if (type == BLX_THUMB32) {
			x = (s << 24) | (i1 << 23) | (i2 << 22) | ((high_instruction & 0x3FF) << 12) | ((low_instruction & 0x7FE) << 1);
			imm32 = s ? (x | (0xFFFFFFFF << 25)) : x;
			value = ALIGN_PC(pc) + imm32;
		}
		else if (type == BL_THUMB32) {
			x = (s << 24) | (i1 << 23) | (i2 << 22) | ((high_instruction & 0x3FF) << 12) | ((low_instruction & 0x7FF) << 1);
			imm32 = s ? (x | (0xFFFFFFFF << 25)) : x;
			value = ALIGN_PC(pc) + imm32 + 1;
		}
		else if (type == B1_THUMB32) {
			x = (s << 20) | (i1 << 19) | (i2 << 18) | ((high_instruction & 0x3F) << 12) | ((low_instruction & 0x7FF) << 1);
			imm32 = s ? (x | (0xFFFFFFFF << 21)) : x;
			value = ALIGN_PC(pc) + imm32 + 1;
		}
		else if (type == B2_THUMB32) {
			x = (s << 24) | (i1 << 23) | (i2 << 22) | ((high_instruction & 0x3FF) << 12) | ((low_instruction & 0x7FF) << 1);
			imm32 = s ? (x | (0xFFFFFFFF << 25)) : x;
			value = ALIGN_PC(pc) + imm32 + 1;
		}
		trampoline_instructions[idx++] = value & 0xFFFF;
		trampoline_instructions[idx++] = value >> 16;
		offset = idx;
	}
	else if (type == ADR1_THUMB32 || type == ADR2_THUMB32 || type == LDR_THUMB32) {
		int r;
		uint32_t imm32;
		uint32_t value;
		
		if (type == ADR1_THUMB32 || type == ADR2_THUMB32) {
			uint32_t i;
			uint32_t imm3;
			uint32_t imm8;
		
			r = (low_instruction & 0xF00) >> 8;
			i = (high_instruction & 0x400) >> 10;
			imm3 = (low_instruction & 0x7000) >> 12;
			imm8 = instruction & 0xFF;
			
			imm32 = (i << 11) | (imm3 << 8) | imm8;

			if (type == ADR1_THUMB32) {
				value = ALIGN_PC(pc) - imm32;
			}
			else {
				value = ALIGN_PC(pc) + imm32;
			}
		}
		else {
			int is_add;
			uint32_t *addr;
			
			is_add = (high_instruction & 0x80) >> 7;
			r = low_instruction >> 12;
			imm32 = low_instruction & 0xFFF;
			
			if (is_add) {
				addr = (uint32_t *) (ALIGN_PC(pc) + imm32);
			}
			else {
				addr = (uint32_t *) (ALIGN_PC(pc) - imm32);
			}
			
			value = addr[0];
		}

		// ldr.w rr, [pc, 2]
		trampoline_instructions[0] = 0xF8DF;
		trampoline_instructions[1] = r << 12 | 4;

		trampoline_instructions[2] = 0xBF00;     // nop
		trampoline_instructions[3] = 0xE001;	// b pc, #2
		trampoline_instructions[4] = value & 0xFFFF;
		trampoline_instructions[5] = value >> 16;
		offset = 6;
	}

	else if (type == TBB_THUMB32 || type == TBH_THUMB32) {
		int rm;
		int r;
		int rx;
		
		rm = low_instruction & 0xF;
		
		for (r = 7;; --r) {
			if (r != rm) {
				break;
			}
		}
		
		for (rx = 7; ; --rx) {
			if (rx != rm && rx != r) {
				break;
			}
		}
		
		trampoline_instructions[0] = 0xB400 | (1 << rx);	// push {rx}
		trampoline_instructions[1] = 0x4805 | (r << 8);	// ldr rr, [pc, #20]
		trampoline_instructions[2] = 0x4600 | (rm << 3) | rx;	// mov rx, rm
		if (type == TBB_THUMB32) {
			trampoline_instructions[3] = 0xEB00 | r;
			trampoline_instructions[4] = 0x0000 | (rx << 8) | rx;	// add.w rx, rr, rx
			trampoline_instructions[5] = 0x7800 | (rx << 3) | rx; 	// ldrb rx, [rx]
		}
		else if (type == TBH_THUMB32) {
			trampoline_instructions[3] = 0xEB00 | r;
			trampoline_instructions[4] = 0x0040 | (rx << 8) | rx;	// add.w rx, rr, rx, lsl #1
			trampoline_instructions[5] = 0x8800 | (rx << 3) | rx; 	// ldrh rx, [rx]
		}
		trampoline_instructions[6] = 0xEB00 | r;
		trampoline_instructions[7] = 0x0040 | (r << 8) | rx;	// add rr, rr, rx, lsl #1
		trampoline_instructions[8] = 0x3001 | (r << 8);	// add rr, #1
		trampoline_instructions[9] = 0xBC00 | (1 << rx);	// pop {rx}
		trampoline_instructions[10] = 0x4700 | (r << 3);	// bx rr
		trampoline_instructions[11] = 0xBF00;
		trampoline_instructions[12] = pc & 0xFFFF;
		trampoline_instructions[13] = pc >> 16;
		offset = 14;
	}
	else {
		trampoline_instructions[0] = high_instruction;
		trampoline_instructions[1] = low_instruction;
		offset = 2;
	}

	return offset;
}

static bool relocateInstructionInThumb(uint32_t target_addr, uint16_t *orig_instructions, int length, uint16_t *trampoline_instructions, int *orig_boundaries, int *trampoline_boundaries, int *count, int *trampoline_length)
{
	int orig_pos;
	int trampoline_pos;
	uint32_t pc;
	uint32_t lr;

	orig_pos = 0;
	trampoline_pos = 0;
	pc = target_addr + 4;
	*count = 0;
	while (orig_pos < (int) (length / sizeof(uint16_t))) {
		int offset;

		if (*count >= 6) return false;
		orig_boundaries[*count] = orig_pos * sizeof(uint16_t);
		trampoline_boundaries[*count] = trampoline_pos * sizeof(uint16_t);
		++(*count);
		
		if ((orig_instructions[orig_pos] >> 11) >= 0x1D && (orig_instructions[orig_pos] >> 11) <= 0x1F) {
			if (orig_pos + 1 >= (int) (length / sizeof(uint16_t))) return false;
			offset = relocateInstructionInThumb32(pc, orig_instructions[orig_pos], orig_instructions[orig_pos + 1], &trampoline_instructions[trampoline_pos]);
			pc += sizeof(uint32_t);
			trampoline_pos += offset;
			orig_pos += 2;
		}
		else {
			offset = relocateInstructionInThumb16(pc, orig_instructions[orig_pos], &trampoline_instructions[trampoline_pos]);
			pc += sizeof(uint16_t);
			trampoline_pos += offset;
			++orig_pos;
		}
		
	}

	lr = target_addr + orig_pos * sizeof(uint16_t) + 1;
	trampoline_instructions[trampoline_pos] = 0xF8DF;
	trampoline_instructions[trampoline_pos + 1] = 0xF000;	// ldr.w pc, [pc]
	trampoline_instructions[trampoline_pos + 2] = lr & 0xFFFF;
	trampoline_instructions[trampoline_pos + 3] = lr >> 16;
	*trampoline_length = (trampoline_pos + 4) * sizeof(uint16_t);
	return true;
}

static bool relocateInstructionInArm(uint32_t target_addr, uint32_t *orig_instructions, int length, uint32_t *trampoline_instructions, int *orig_boundaries, int *trampoline_boundaries, int *count, int *trampoline_length)
{
	uint32_t pc;
	uint32_t lr;
	int orig_pos;
	int trampoline_pos;

	pc = target_addr + 8;
	lr = target_addr + length;

	trampoline_pos = 0;
	*count = 0;
	for (orig_pos = 0; orig_pos < (int) (length / sizeof(uint32_t)); ++orig_pos) {
		uint32_t instruction;
		int type;

		if (*count >= 6) return false;
		orig_boundaries[*count] = orig_pos * sizeof(uint32_t);
		trampoline_boundaries[*count] = trampoline_pos * sizeof(uint32_t);
		++(*count);

		instruction = orig_instructions[orig_pos];
		type = getTypeInArm(instruction);
		if (type == BCOND_BL_ARM) {
			uint32_t x = (instruction & 0xFFFFFFu) << 2;
			uint32_t condition = instruction >> 28;
			uint32_t imm32 = (x & 0x2000000u) ? (x | 0xFC000000u) : x;
			trampoline_instructions[trampoline_pos++] = 0x0A000000u | ((condition ^ 1u) << 28) | 2u;
			trampoline_instructions[trampoline_pos++] = 0xE28FE004;	// add lr, pc, #4
			trampoline_instructions[trampoline_pos++] = 0xE51FF004;	// ldr pc, [pc, #-4]
			trampoline_instructions[trampoline_pos++] = pc + imm32;
		}
		else if (type == BCOND_ARM) {
			uint32_t x = (instruction & 0xFFFFFFu) << 2;
			uint32_t condition = instruction >> 28;
			uint32_t imm32 = (x & 0x2000000u) ? (x | 0xFC000000u) : x;
			trampoline_instructions[trampoline_pos++] = 0x0A000000u | ((condition ^ 1u) << 28) | 1u;
			trampoline_instructions[trampoline_pos++] = 0xE51FF004;	// ldr pc, [pc, #-4]
			trampoline_instructions[trampoline_pos++] = pc + imm32;
		}
		else if (type == BLX_ARM || type == BL_ARM || type == B_ARM || type == BX_ARM) {
			uint32_t x;
			int top_bit;
			uint32_t imm32;
			uint32_t value;

			if (type == BLX_ARM || type == BL_ARM) {
				trampoline_instructions[trampoline_pos++] = 0xE28FE004;	// add lr, pc, #4
			}
			trampoline_instructions[trampoline_pos++] = 0xE51FF004;  	// ldr pc, [pc, #-4]
			if (type == BLX_ARM) {
				x = ((instruction & 0xFFFFFF) << 2) | ((instruction & 0x1000000) >> 23);
			}
			else if (type == BL_ARM || type == B_ARM) {
				x = (instruction & 0xFFFFFF) << 2;
			}
			else {
				x = 0;
			}
			
			top_bit = x >> 25;
			imm32 = top_bit ? (x | (0xFFFFFFFF << 26)) : x;
			if (type == BLX_ARM) {
				value = pc + imm32 + 1;
			}
			else {
				value = pc + imm32;
			}
			trampoline_instructions[trampoline_pos++] = value;
			
		}
		else if (type == ADD_ARM) {
			int rd;
			int rm;
			int r;
			
			rd = (instruction & 0xF000) >> 12;
			rm = instruction & 0xF;
			
			for (r = 12; ; --r) {
				if (r != rd && r != rm) {
					break;
				}
			}
			
			trampoline_instructions[trampoline_pos++] = 0xE52D0004 | (r << 12);	// push {rr}
			trampoline_instructions[trampoline_pos++] = 0xE59F0008 | (r << 12);	// ldr rr, [pc, #8]
			trampoline_instructions[trampoline_pos++] = (instruction & 0xFFF0FFFF) | (r << 16);
			trampoline_instructions[trampoline_pos++] = 0xE49D0004 | (r << 12);	// pop {rr}
			trampoline_instructions[trampoline_pos++] = 0xE28FF000;	// add pc, pc
			trampoline_instructions[trampoline_pos++] = pc;
		}
		else if (type == ADR1_ARM || type == ADR2_ARM || type == LDR_ARM || type == MOV_ARM) {
			int r;
			uint32_t value = 0;
			
			r = (instruction & 0xF000) >> 12;
			
			if (type == ADR1_ARM || type == ADR2_ARM || type == LDR_ARM) {
				uint32_t imm32;
				
				imm32 = instruction & 0xFFF;
				if (type == ADR1_ARM) {
					value = pc + imm32;
				}
				else if (type == ADR2_ARM) {
					value = pc - imm32;
				}
				else if (type == LDR_ARM) {
					int is_add;
					
					is_add = (instruction & 0x800000) >> 23;
					if (is_add) {
						value = ((uint32_t *) (pc + imm32))[0];
					}
					else {
						value = ((uint32_t *) (pc - imm32))[0];
					}
				}
			}
			else {
				value = pc;
			}
				
			trampoline_instructions[trampoline_pos++] = 0xE51F0000 | (r << 12);	// ldr rr, [pc]
			trampoline_instructions[trampoline_pos++] = 0xE28FF000;	// add pc, pc
			trampoline_instructions[trampoline_pos++] = value;
		}
		else {
			trampoline_instructions[trampoline_pos++] = instruction;
		}
		pc += sizeof(uint32_t);
	}
	
	trampoline_instructions[trampoline_pos++] = 0xe51ff004;	// ldr pc, [pc, #-4]
	trampoline_instructions[trampoline_pos++] = lr;
	*trampoline_length = trampoline_pos * sizeof(uint32_t);
	return true;
}

bool relocateInstruction(uint32_t target_addr, void *orig_instructions, int length, void *trampoline_instructions, int *orig_boundaries, int *trampoline_boundaries, int *count, int *trampoline_length)
{
	if (orig_instructions == NULL || trampoline_instructions == NULL || orig_boundaries == NULL
			|| trampoline_boundaries == NULL || count == NULL || trampoline_length == NULL) return false;
	if ((target_addr & 1u) != 0u) {
		if (length != 12) return false;
		return relocateInstructionInThumb(target_addr - 1, (uint16_t *) orig_instructions, length,
				(uint16_t *) trampoline_instructions, orig_boundaries, trampoline_boundaries, count, trampoline_length);
	}
	if (length != 8) return false;
	return relocateInstructionInArm(target_addr, (uint32_t *) orig_instructions, length,
			(uint32_t *) trampoline_instructions, orig_boundaries, trampoline_boundaries, count, trampoline_length);
}
#endif