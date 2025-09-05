
#include <stdbool.h>
#include "rk_crc.h"



uint32_t rk_crc32(uint32_t crc, const void *buf, size_t len)
{
	static uint32_t crc32_tbl[256] = { };
	if(crc32_tbl[255] == 0)
	{
        const uint32_t Poly = 0x04C10DB7;
        for(size_t i = 0; i < 256; i++)
        {
            uint32_t c = i << 24;
            for(size_t j = 0; j < 8; j++)
            {
                bool b = (c & 0x80000000);
                c <<= 1;
                if(b)
                    c ^= Poly;
            }
            crc32_tbl[i] = c;
        }
	}
	const uint8_t *pBytes = (const uint8_t *)buf;
	for (size_t i = 0; i < len; i++)
		crc = (crc << 8) ^ crc32_tbl[(crc >> 24) ^ pBytes[i]];
	return crc;
}


uint16_t rk_crc16(uint16_t crc, const void *buf, size_t len)
{
	static uint16_t crc16_tbl[256] = { };
	if(crc16_tbl[255] == 0)
	{
        const uint16_t poly = 0x1021;
        for(size_t i = 0; i < 256; i++)
        {
            uint16_t c = i << 8;
            for(size_t j = 0; j < 8; j++)
            {
                bool b = (c & 0x8000);
                c <<= 1;
                if(b)
                    c ^= poly;
            }
            crc16_tbl[i] = c;
        }
	}
	const uint8_t *pBytes = (const uint8_t*)buf;
	for(size_t i = 0; i < len; i++)
        crc = (crc << 8) ^ crc16_tbl[(crc >> 8) ^ pBytes[i]];
	return crc;
}

