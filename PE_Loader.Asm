.386
.model flat, stdcall
.stack 100h
option casemap :none  ;case sensitive
include user32.inc
include kernel32.inc
include windows.inc
include msvcrt.inc
include Functions.asm
includelib c:\masm32\lib\user32.lib
includelib c:\masm32\lib\kernel32.lib
includelib c:\masm32\lib\windows.lib
includelib c:\masm32\lib\msvcrt.lib

IMAGE_BASE_RELOCATION_ENTRY struct
	Entry word ?
IMAGE_BASE_RELOCATION_ENTRY ends

.data
	InputPath 	db 	"input_pe.txt",0
	PEPath		db	255 dup(0)
	FileSizeHigh	dd	?
	HandleInput	dd	?
	HandleFile 	dd 	?
	FileSize 	dd 	?
	
	IDD 	IMAGE_DATA_DIRECTORY	<>
	IDH	dd 	?
	INH	dd	?
	IFH	dd	?
	IOH	dd	?
	ISH	dd	?
	
	IsDLL 	dw 	?
	i 	dd	?
	
	pBufImg 	dd 	?	;	addr of PE file loaded into memory
	pBufInMem 	dd 	?	;	addr of in-mem PE 
	BytesRead 	dd 	?
	NumOfSections 	dw 	?
	
	SizeOfImage		dd 	?
	ImageBase		dd	?
	AddressOfEntryPoint 	dd 	?
	
	pDataDirectoryExport	IMAGE_DATA_DIRECTORY	<>
	pDataDirectoryImport	IMAGE_DATA_DIRECTORY	<>
	pDataDirectoryReloc	IMAGE_DATA_DIRECTORY	<>
	pDataDirectoryException	IMAGE_DATA_DIRECTORY	<>
	
	pImageBaseRelocation		dd	?	;	IMAGE_BASE_RELOCATION		<>
	pImageBaseRelocationEntry 	dd	? 	;	IMAGE_BASE_RELOCATION_ENTRY	<> 
	NumOfIBRE	dd	?	
	relocOffset	dd	?
	relocAt		dd	?
	
	pImageImportDescriptor 	dd 	?	;	IMAGE_IMPORT_DESCRIPTOR
	dllName 		dd	?	;	db	255 dup(0) ;	PCHAR
	pOriginalFirstThunk 	dd	?	;	IMAGE_THUNK_DATA
	pFirstThunk 		dd	?
	isOrdinal 		db	?	;	BOOL
	hModule 		dd	?	;	HMODULE 
	pImageImportByName 	dd	?	;	IMAGE_IMPORT_BY_NAME
	funcAddress 		dd	?	;	LPVOID
	
	pEntry 		dd	?	;	LPVOID
.code
start:
	invoke 	CreateFile, addr InputPath, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0
	mov 	HandleInput, eax
	invoke 	GetFileSize, HandleInput, addr FileSizeHigh
	mov 	FileSize, eax
	invoke 	ReadFile, HandleInput, addr PEPath, FileSize, offset BytesRead, 0
	mov 	FileSize, 0
	invoke 	CloseHandle, HandleInput
	
	push 	0
	push 	FILE_ATTRIBUTE_NORMAL
	push 	OPEN_EXISTING
	push 	0
	push 	FILE_SHARE_READ
	push 	GENERIC_READ
	push 	offset PEPath
	call 	CreateFile
	mov 	HandleFile, eax
	
	invoke 	GetFileSize, HandleFile, addr FileSize
	mov 	FileSize, eax
	push 	PAGE_READWRITE
	push 	MEM_RESERVE OR MEM_COMMIT
	push 	FileSize
	push 	0
	call 	VirtualAlloc
	mov 	pBufImg, eax
	
	mov 	BytesRead, 0
	invoke 	ReadFile, HandleFile, pBufImg, FileSize, offset BytesRead, 0
	
	mov 	eax, pBufImg
	add 	eax, [eax].IMAGE_DOS_HEADER.e_lfanew
	mov 	INH, eax 
	
	mov 	ebx, eax
	add 	ebx, 4
	mov 	IFH, ebx
	
	mov 	ebx, eax
	add 	ebx, 24d
	mov 	IOH, ebx
	
	mov 	esi, IFH
	mov 	AX, [esi].IMAGE_FILE_HEADER.NumberOfSections
	MOV 	NumOfSections, ax
	
	mov 	ax, [esi].IMAGE_FILE_HEADER.Characteristics
	and 	ax, IMAGE_FILE_DLL
	mov 	IsDLL, ax
	
	mov 	esi, IOH
	mov 	eax, [esi].IMAGE_OPTIONAL_HEADER.ImageBase
	mov 	ImageBase, eax
	;mov eax, [esi].IMAGE_OPTIONAL_HEADER.ImageBase+4
	;mov dword ptr [ImageBase+4], eax
	mov 	eax, [esi].IMAGE_OPTIONAL_HEADER.AddressOfEntryPoint
	mov 	AddressOfEntryPoint, eax
	mov 	eax, [esi].IMAGE_OPTIONAL_HEADER.SizeOfImage
	mov 	SizeOfImage, eax
	
	mov 	esi, IOH
	movzx 	eax, [esi].IMAGE_OPTIONAL_HEADER.Magic
	add 	esi, 60h	;	[esi].IMAGE_OPTIONAL_HEADER.DataDirectory
	cmp 	eax, 20bh
	jne 	pe32
	add 	esi, 10h
pe32:
	lea 	edi, pDataDirectoryExport
	mov 	eax, [esi].IMAGE_DATA_DIRECTORY.VirtualAddress
	mov 	[edi].IMAGE_DATA_DIRECTORY.VirtualAddress, eax
	mov 	eax, [esi].IMAGE_DATA_DIRECTORY.isize
	mov 	[edi].IMAGE_DATA_DIRECTORY.isize, eax
	
	lea 	edi, pDataDirectoryImport
	mov 	eax, [esi+8].IMAGE_DATA_DIRECTORY.VirtualAddress
	mov 	[edi].IMAGE_DATA_DIRECTORY.VirtualAddress, eax
	mov 	eax, [esi+8].IMAGE_DATA_DIRECTORY.isize
	mov 	[edi].IMAGE_DATA_DIRECTORY.isize, eax
	
	lea 	edi, pDataDirectoryReloc
	mov 	eax, [esi+28h].IMAGE_DATA_DIRECTORY.VirtualAddress
	mov 	[edi].IMAGE_DATA_DIRECTORY.VirtualAddress, eax
	mov 	eax, [esi+28h].IMAGE_DATA_DIRECTORY.isize
	mov 	[edi].IMAGE_DATA_DIRECTORY.isize, eax
	
	lea 	edi, pDataDirectoryException
	mov 	eax, [esi+18h].IMAGE_DATA_DIRECTORY.VirtualAddress
	mov 	[edi].IMAGE_DATA_DIRECTORY.VirtualAddress, eax
	mov 	eax, [esi+18h].IMAGE_DATA_DIRECTORY.isize
	mov 	[edi].IMAGE_DATA_DIRECTORY.isize, eax
	
	invoke 	VirtualAlloc, 0, SizeOfImage, MEM_RESERVE OR MEM_COMMIT, PAGE_READWRITE
	mov 	pBufInMem, eax
	
	mov 	eax, IOH
	mov 	ebx, IFH
	movzx 	ecx, [ebx].IMAGE_FILE_HEADER.SizeOfOptionalHeader
	add 	eax, ecx
	mov 	ISH, eax
	mov 	i, 0
nextSection:
	mov 	eax,i
	movzx 	ecx, NumOfSections
	cmp 	eax,ecx
	jge 	doneSections
	
	mov 	ebx, ISH
	mov 	edx, 40
	mul 	edx
	add 	ebx, eax
	
	mov 	ecx, [ebx].IMAGE_SECTION_HEADER.SizeOfRawData
	mov 	esi, pBufImg
	add 	esi, [ebx].IMAGE_SECTION_HEADER.PointerToRawData
	mov 	edi, pBufInMem
	add 	edi, [ebx].IMAGE_SECTION_HEADER.VirtualAddress
	rep 	movsb
	
	inc 	i
	jmp 	nextSection
doneSections:
	mov 	eax, pDataDirectoryReloc.VirtualAddress
	add 	eax, pBufInMem
	mov 	pImageBaseRelocation, eax
;	add eax, 4
;	mov pImageBaseRelocation+4, eax
	mov 	eax, pBufInMem
	sub 	eax, ImageBase
	mov 	relocOffset, eax
reloc_loop:
	mov 	eax, pImageBaseRelocation
	mov 	ebx, [eax].IMAGE_BASE_RELOCATION.VirtualAddress
	cmp 	ebx, 0
	je 	end_reloc_loop
	mov 	eax, [eax].IMAGE_BASE_RELOCATION.SizeOfBlock
	sub 	eax, sizeof IMAGE_BASE_RELOCATION
	push 	ecx
	push	edx
	mov 	ecx, sizeof IMAGE_BASE_RELOCATION_ENTRY
	xor	edx, edx
	div 	ecx
	pop	edx
	pop 	ecx
	mov 	NumOfIBRE, eax
	mov	eax, pImageBaseRelocation
	add 	eax, sizeof IMAGE_BASE_RELOCATION
	mov 	pImageBaseRelocationEntry, eax
	
	mov 	relocAt, 0
	mov 	i, 0
next_ibre:
	mov 	ecx, i
	cmp 	ecx, NumOfIBRE
	jge 	end_ibre_loop
	
	mov 	eax, pBufInMem 
	mov 	ebx, pImageBaseRelocation
	add 	eax, [ebx].IMAGE_BASE_RELOCATION.VirtualAddress
	xor 	ebx, ebx
	mov 	ebx, pImageBaseRelocationEntry	; 	Offset
	mov 	ebx, [ebx]
	and 	bx, 0fffh
	movzx 	ebx, bx
	add 	eax, ebx
	mov 	relocAt, eax
	mov 	ebx, pImageBaseRelocationEntry	; 	Offset
	push 	eax
	mov	eax, ebx
;	mul	ecx
	add	eax, 2
	mov 	pImageBaseRelocationEntry, eax
	pop	eax
	mov 	ebx, [ebx]
;	lea 	ebx, pImageBaseRelocationEntry	;	Type
	shr 	bx, 12
	and 	bx, 0fh
	mov 	edx, relocOffset
	cmp 	bx, 0
	je 	IRB_ABS
	cmp 	bx, 1
	je 	IRB_HIGH
	cmp 	bx, 2
	je 	IRB_LOW
	cmp 	bx, 3
	je 	IRB_HILO
	cmp 	bx, 10
	je 	IRB_DIR64
;	eax: relocAt
IRB_ABS:
	nop
	jmp 	switch_break
IRB_HIGH:
	shr 	edx, 10h
	add 	eax, edx
	mov 	relocAt, eax
	jmp 	switch_break
IRB_LOW:
	and 	edx, 0FFFFh
	add 	eax, edx
	mov 	relocAt, eax
	jmp 	switch_break
IRB_HILO:
;	add eax, edx
;	mov relocAt, eax
	mov	eax, relocAt
	mov     eax, [eax]
	add     eax, relocOffset
	mov	esi, relocAt
   	mov     [esi], eax
	jmp 	switch_break
IRB_DIR64:
	add 	eax, edx
	mov 	relocAt, eax
	jmp 	switch_break
switch_break:
	inc 	i
	jmp 	next_ibre
end_ibre_loop:
	mov 	eax, pImageBaseRelocation
	add 	eax, [eax+4]
	mov 	pImageBaseRelocation, eax
	jmp 	reloc_loop
end_reloc_loop:
	invoke 	AddOffset, pBufInMem, pDataDirectoryImport.VirtualAddress
	mov 	pImageImportDescriptor, eax	

next_thunk:
	mov 	eax, pImageImportDescriptor
iid_loop:	; image import descriptor loop
	mov 	eax, [eax].IMAGE_IMPORT_DESCRIPTOR.FirstThunk
	cmp 	eax, 0
	je 	break_iid
	mov 	eax, pImageImportDescriptor
	mov 	eax, [eax].IMAGE_IMPORT_DESCRIPTOR.OriginalFirstThunk
	cmp 	eax, 0
	je 	break_iid
	mov 	eax, pImageImportDescriptor
	invoke 	AddOffset, pBufInMem, [eax].IMAGE_IMPORT_DESCRIPTOR.Name1
	mov 	dllName, eax
	invoke 	GetModuleHandle, dllName
	mov 	hModule, eax
	cmp 	eax, INVALID_HANDLE_VALUE
	je 	dll_loaded
	cmp 	eax, 0
	jne 	dll_loaded
	invoke 	LoadLibrary, dllName
	mov 	hModule, eax
dll_loaded:
	mov 	eax, pImageImportDescriptor
	invoke 	AddOffset, pBufInMem, [eax].IMAGE_IMPORT_DESCRIPTOR.OriginalFirstThunk
	mov 	pOriginalFirstThunk, eax
	mov 	eax, pImageImportDescriptor
	invoke 	AddOffset, pBufInMem, [eax].IMAGE_IMPORT_DESCRIPTOR.FirstThunk
	mov 	pFirstThunk, eax
thunk_loop:
	mov 	eax, pOriginalFirstThunk
	mov 	ebx, pFirstThunk
	mov 	eax, [eax].IMAGE_THUNK_DATA.u1.Function
	mov 	ebx, [ebx].IMAGE_THUNK_DATA.u1.Function
	cmp 	eax, 0
	je 	end_thunk_loop
	cmp 	ebx, 0 
	je 	end_thunk_loop
	mov 	esi, pOriginalFirstThunk
	mov 	eax, [esi]
	and 	eax, 80000000h
	cmp 	eax, 0
	je 	is_not_ordinal
	;mov isOrdinal, FALSE
	;invoke GetProcAddress, hModule, IMAGE_ORDINAL
	mov 	eax, pOriginalFirstThunk
	mov 	eax, [eax]
	and 	eax, 0FFFFh
	push 	eax
	push 	hModule
	call 	GetProcAddress
	jmp 	set_func_name
is_not_ordinal:
	mov 	eax, pOriginalFirstThunk
	invoke 	AddOffset, pBufInMem, [eax].IMAGE_THUNK_DATA.u1.AddressOfData
	mov 	pImageImportByName, eax
	lea 	eax, [eax].IMAGE_IMPORT_BY_NAME.Name1
	push 	eax
	push 	hModule
	call 	GetProcAddress
;	mov 	pImageImportByName, eax
;	invoke GetProcAddress,hModule, [eax].IMAGE_IMPORT_BY_NAME.Name1
set_func_name:
	mov 	funcAddress, eax 
	mov	eax, pFirstThunk
	mov	ecx, funcAddress
	mov	[eax], ecx
	mov 	eax, pOriginalFirstThunk
	add 	eax, sizeof IMAGE_THUNK_DATA
	mov 	pOriginalFirstThunk, eax
	mov 	eax, pFirstThunk
	add 	eax, sizeof IMAGE_THUNK_DATA
	mov 	pFirstThunk, eax
	jmp 	thunk_loop
end_thunk_loop:
	mov 	eax, pImageImportDescriptor
	add 	eax, sizeof IMAGE_IMPORT_DESCRIPTOR
	mov 	pImageImportDescriptor, eax
	jmp 	next_thunk
break_iid:
	push 	pBufInMem
	call 	AssignCorrectPagePerms

	push 	AddressOfEntryPoint
	push 	pBufInMem
	call 	AddOffset
	mov 	pEntry, eax
;	call eax
	jmp 	eax
;	push    0 
;	push    0                 
;	push    0                 
;	push    pEntry            
;	push    0                 
;	push    0                 
;	call    CreateThread  	
	
;	push    -1                
;	push    eax               
;	call    WaitForSingleObject
	
;	invoke 	MessageBox, 0, addr InputPath, addr InputPath, 0
	invoke 	ExitProcess, 0
end start
