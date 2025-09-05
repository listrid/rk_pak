#pragma once
#include <stddef.h>
#include <stdint.h>


// !!! Not standard CRC32
uint32_t rk_crc32(uint32_t crc, const void* buf, size_t len);
uint16_t rk_crc16(uint16_t crc, const void* buf, size_t len);

