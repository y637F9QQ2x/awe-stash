# awe-stash BOF -- AWE physical page staging primitive.

NAME    := awe_stash
SRC     := entry.c
COMMON  := common

CC      := C:/msys64/mingw64/bin/x86_64-w64-mingw32-gcc
STRIP   := C:/msys64/mingw64/bin/objcopy --strip-unneeded --remove-section=.rdata$$zzz
OBJDUMP := C:/msys64/mingw64/bin/objdump
STRINGS := C:/msys64/mingw64/bin/strings

CFLAGS  := -I$(COMMON) -Os -fno-jump-tables -fno-asynchronous-unwind-tables \
           -fno-ident -c -DBOF -DWIN64
WARN    := -Wall -Wextra -Wno-unused-function

all: $(NAME).x64.o

$(NAME).x64.o: $(SRC)
	$(CC) $(CFLAGS) $(WARN) -o $@ $(SRC)
	$(STRIP) $@

# Standalone test exe -- links ntdll for Nt* API stubs via import lib.
test: $(SRC)
	$(CC) -I$(COMMON) -g -O0 -DTEST -o $(NAME).exe $(SRC) $(COMMON)/beacon_stubs.c -lntdll

# Verify OPSEC: no CRT helpers, no DFR symbols, no sensitive strings.
verify: $(NAME).x64.o
	@$(OBJDUMP) -r $(NAME).x64.o | grep -E '__chkstk_ms|__udivdi3|__divdi3|__u?moddi3' \
	  && echo "WARNING: CRT helper relocation present" || echo "OK: no CRT helper relocations"
	@echo "--- .rdata string check ---"
	@$(OBJDUMP) -s -j .rdata $(NAME).x64.o 2>/dev/null || echo "(no .rdata section)"
	@echo "--- DFR symbol check ---"
	@$(OBJDUMP) -t $(NAME).x64.o | grep -iE 'NTDLL\$$|KERNEL32\$$|KERNELBASE\$$|ADVAPI32\$$' \
	  && echo "WARNING: DFR symbols found" || echo "OK: no NTDLL/KERNEL32 DFR symbols"
	@echo "--- sensitive string check ---"
	@$(STRINGS) $(NAME).x64.o | grep -iE 'ntdll|kernel32|kernelbase|advapi|NtAlloc|NtWrite|NtProtect|NtCreate|NtMap|NtOpen|NtFlush|NtSet|NtQuery|NtClose|NtRead|NtFree|RtlAdjust|CreateFile|Physical|AWE' \
	  && echo "WARNING: sensitive strings found" || echo "OK: no sensitive strings"
	@echo "--- compiler ident check ---"
	@$(OBJDUMP) -h $(NAME).x64.o | grep -i 'rdata\$$zzz\|\.comment' \
	  && echo "WARNING: compiler ident section present" || echo "OK: no compiler ident"

clean:
	rm -f *.o *.exe

.PHONY: all test verify clean
