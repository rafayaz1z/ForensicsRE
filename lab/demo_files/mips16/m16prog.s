# rx-16: own MIPS16e test program (assembled with GNU as, never run). Ordinary MIPS code calls a MIPS16e function with jalx.
	.text
	.set	nomips16
	.globl	__start
	.ent	__start
__start:
	addiu	$sp, $sp, -32
	sw	$ra, 28($sp)
	li	$a0, 7
	jalx	sum16
	nop
	lw	$ra, 28($sp)
	jr	$ra
	addiu	$sp, $sp, 32
	.end	__start

	.set	mips16
	.globl	sum16
	.ent	sum16
sum16:					# sum of i*3 for i below a0, with a table lookup and a byte loop
	save	32, $ra, $s0, $s1
	move	$s0, $a0
	li	$s1, 0
	li	$v1, 0
1:	cmp	$v1, $s0
	bteqz	2f
	move	$v0, $v1
	sll	$v0, $v0, 1
	addu	$v0, $v0, $v1
	addu	$s1, $s1, $v0
	addiu	$v1, 1
	b	1b
2:	la	$a1, table
	lw	$a2, 4($a1)
	addu	$s1, $s1, $a2
	li	$a3, 1000
	slt	$s1, $a3
	btnez	3f
	addiu	$s1, -100
3:	lbu	$a0, 0($a1)
	beqz	$a0, 4f
	sb	$a0, 1($a1)
4:	move	$v0, $s1
	neg	$a2, $v0
	not	$a3, $a2
	mult	$a2, $a3
	mflo	$a0
	srl	$a0, $a0, 3
	sra	$a0, $a0, 2
	sw	$a0, 8($a1)
	zeb	$a0
	sh	$a0, 12($a1)
	addiu	$sp, -8
	addiu	$sp, 8
	jal	helper16
	li	$a0, 0x1234
	restore	32, $ra, $s0, $s1
	jr	$ra
	.end	sum16

	.globl	helper16
	.ent	helper16
helper16:
	addiu	$v0, $a0, 3
	sltu	$v0, $a0
	move	$v0, $24
	jr	$ra
	.end	helper16

	.data
table:	.word	1, 2, 3, 4, 5
