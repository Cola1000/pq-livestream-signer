/* Raspberry Pi Pico (RP2040): 2 MiB flash, 256 KiB SRAM (SRAM4/5 banks unused).
   The last flash sector (4 KiB, 0x101FF000) is reserved for the signer key. */
MEMORY {
    BOOT2 : ORIGIN = 0x10000000, LENGTH = 0x100
    FLASH : ORIGIN = 0x10000100, LENGTH = 2048K - 0x100 - 4K
    RAM   : ORIGIN = 0x20000000, LENGTH = 256K
}
