// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <string.h>
#include <elf.h>
#include <errno.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);
	void (*entry)() = NULL;
	void *spTop = NULL;

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */

	const unsigned char elf_magic[] = {127, 69, 76, 70};
	unsigned char *ptr = (unsigned char *)elf_contents;

	for (int i = 0; i < 4; i++) {
		if (*ptr != elf_magic[i]) {
			perror("Not a valid ELF file");
			exit(3);
		}
		ptr++;
	}

	if (*ptr != 2) {
		perror("Not a 64-bit ELF");
		exit(4);
	}
	ptr++;

	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 *
	 * +
	 *
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */

	Elf64_Ehdr *header = (Elf64_Ehdr *) elf_contents;

	if (header->e_type != ET_DYN) {
		Elf64_Phdr *section = (Elf64_Phdr *) (elf_contents + header->e_phoff);

		for (int i = 0; i < header->e_phnum; i++) {
			if (section[i].p_type == PT_LOAD) {
				long offset = section[i].p_vaddr % 4096;
				void *effectiveAddress = (void *)(section[i].p_vaddr - offset);

				int flags = 0;

				if (section[i].p_flags & 0x4)
					flags = flags | PROT_READ;

				if (section[i].p_flags & 0x2)
					flags = flags | PROT_WRITE;

				if (section[i].p_flags & 0x1)
					flags = flags | PROT_EXEC;

				void *newSection = mmap(effectiveAddress, section[i].p_memsz + offset, 7, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

				memcpy(effectiveAddress + offset, elf_contents + section[i].p_offset, section[i].p_filesz);

				if (section[i].p_memsz > section[i].p_filesz)
					memset(effectiveAddress + offset + section[i].p_filesz, 0, section[i].p_memsz - section[i].p_filesz);

				mprotect(effectiveAddress, section[i].p_memsz + offset, flags);
			}
		}

		/**
		 * TODO: Support Static Non-PIE Binaries with libc
		 * Must set up a valid process stack, including:
		 *	- argc, argv, envp
		 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
		 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
		 */

		long stackLimit = 1048576; // 1MB
		void *sp = mmap(NULL, stackLimit, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0);

		spTop = sp + stackLimit;
		int urandomFD = open("/dev/urandom", O_RDONLY);

		spTop -= 16;

		uintptr_t *randomPtr = spTop;

		read(urandomFD, randomPtr, 16);

		int environmentAttrCount = 0;

		while (envp[environmentAttrCount] != NULL)
			environmentAttrCount++;

		char *envAttrAddresses[environmentAttrCount + 1];

		for (int i = environmentAttrCount - 1; i >= 0; i--) {
			int length = strlen(envp[i]) + 1;

			spTop -= length;
			memcpy(spTop, envp[i], length);
			envAttrAddresses[i] = spTop;
		}

		envAttrAddresses[environmentAttrCount] = NULL;

		char *argumentAddresses[argc + 1];

		for (int i = argc - 1; i >= 0; i--) {
			int length = strlen(argv[i]) + 1;

			spTop -= length;
			memcpy(spTop, argv[i], length);
			argumentAddresses[i] = spTop;
		}

		argumentAddresses[argc] = NULL;
		spTop = (void *)((uintptr_t) spTop & ~0xF);

		spTop -= 8;
		*((uint64_t *) spTop) = 0;
		spTop -= 8;
		*((uint64_t *) spTop) = AT_NULL;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) header->e_entry;
		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) AT_ENTRY;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t)randomPtr;
		spTop -= 8;
		*((uint64_t *) spTop) = AT_RANDOM;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) 1000;
		spTop -= 8;
		*((uint64_t *) spTop) = AT_UID;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) 4096;
		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) AT_PAGESZ;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) header->e_phnum;
		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) AT_PHNUM;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) header->e_phentsize;
		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) AT_PHENT;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) (elf_contents + header->e_phoff);
		spTop -= 8;
		*((uint64_t *) spTop) = AT_PHDR;

		for (int i = environmentAttrCount; i >= 0; i--) {
			spTop -= 8;
			*((uint64_t *) spTop) = (uint64_t) envAttrAddresses[i];
		}

		for (int i = argc; i >= 0; i--) {
			spTop -= 8;
			*((uint64_t *) spTop) = (uint64_t) argumentAddresses[i];
		}

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) argc;

		// TODO: Set the entry point and the stack pointer
		entry = (void (*)())header->e_entry;

	} else {

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

		Elf64_Phdr *section = (Elf64_Phdr *) (elf_contents + header->e_phoff);

		unsigned long randomLoadBase = rand();

		while (randomLoadBase < 4096)
			randomLoadBase = rand();

		long sectionTotalSize = 0;

		for (int i = 0; i < header->e_phnum; i++)
			if (section[i].p_type == PT_LOAD)
				sectionTotalSize += section[i].p_memsz;

		randomLoadBase = randomLoadBase - randomLoadBase % 4096;

		for (int i = 0; i < header->e_phnum; i++) {
			if (section[i].p_type == PT_LOAD) {
				long offset = section[i].p_vaddr % 4096;
				void *effectiveAddress = (void *)(randomLoadBase + section[i].p_vaddr - offset);

				int flags = 0;

				if (section[i].p_flags & 0x4)
					flags = flags | PROT_READ;

				if (section[i].p_flags & 0x2)
					flags = flags | PROT_WRITE;

				if (section[i].p_flags & 0x1)
					flags = flags | PROT_EXEC;

				void *newSection = mmap(effectiveAddress, section[i].p_memsz + offset, 7, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

				memcpy(newSection + offset, elf_contents + section[i].p_offset, section[i].p_filesz);

				if (section[i].p_memsz > section[i].p_filesz)
					memset(newSection + offset + section[i].p_filesz, 0, section[i].p_memsz - section[i].p_filesz);

				mprotect(newSection, section[i].p_memsz + offset, flags);
			}
		}

		const long stackLimit = 1048576; // 1 MB
		void *sp = mmap((void *)(randomLoadBase + sectionTotalSize), stackLimit, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0);
		int urandomFD = open("/dev/urandom", O_RDONLY);

		spTop = sp + stackLimit - 16;
		uintptr_t *randomPtr = spTop;

		read(urandomFD, randomPtr, 16);

		int environmentAttrCount = 0;

		while (envp[environmentAttrCount] != NULL)
			environmentAttrCount++;

		char *envAttrAddresses[environmentAttrCount + 1];

		for (int i = environmentAttrCount - 1; i >= 0; i--) {
			int length = strlen(envp[i]) + 1;

			spTop -= length;
			memcpy(spTop, envp[i], length);
			envAttrAddresses[i] = spTop;
		}

		envAttrAddresses[environmentAttrCount] = NULL;

		char *argumentAddresses[argc + 1];

		for (int i = argc - 1; i >= 0; i--) {
			int length = strlen(argv[i]) + 1;

			spTop -= length;
			memcpy(spTop, argv[i], length);
			argumentAddresses[i] = spTop;
		}

		argumentAddresses[argc] = NULL;
		spTop = (void *)((uintptr_t) spTop & ~0xF);

		spTop -= 8;
		*((uint64_t *) spTop) = 0;
		spTop -= 8;
		*((uint64_t *) spTop) = AT_NULL;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) randomLoadBase + header->e_entry;
		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) AT_ENTRY;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t)randomPtr;
		spTop -= 8;
		*((uint64_t *) spTop) = AT_RANDOM;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) 1000;
		spTop -= 8;
		*((uint64_t *) spTop) = AT_UID;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) 4096;
		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) AT_PAGESZ;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) header->e_phnum;
		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) AT_PHNUM;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) header->e_phentsize;
		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) AT_PHENT;

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) (elf_contents + header->e_phoff);
		spTop -= 8;
		*((uint64_t *) spTop) = AT_PHDR;

		for (int i = environmentAttrCount; i >= 0; i--) {
			spTop -= 8;
			*((uint64_t *) spTop) = (uint64_t) envAttrAddresses[i];
		}

		for (int i = argc; i >= 0; i--) {
			spTop -= 8;
			*((uint64_t *) spTop) = (uint64_t) argumentAddresses[i];
		}

		spTop -= 8;
		*((uint64_t *) spTop) = (uint64_t) argc;

		// TODO: Set the entry point and the stack pointer
		entry = (void (*)())randomLoadBase + header->e_entry;

	}

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(spTop), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
