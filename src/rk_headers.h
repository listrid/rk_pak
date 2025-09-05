#pragma once
#include <stddef.h>
#include <stdint.h>

#define RK_LBA_SIZE   512

#define RK_IMAGE_LDR  1
#define RK_IMAGE_RKSS 2

#define RK_MAGIC_BOOT         0x2052444C // 'LDR '
#define RK_MAGIC_IMAGE_NS     0x534E4B52 // 'RKNS'
#define RK_MAGIC_IMAGE_S      0x53534B52 // 'RKSS'

#define RK_FLAGS_HASH_MASK    0x0000000F
#define RK_FLAGS_HASH_SHA256  0x00000001
#define RK_FLAGS_HASH_SM3     0x00000003

#define RK_FLAGS_SIGN_MASK    0x000000F0
#define RK_FLAGS_SIGN_RSA2048 0x00000010
#define RK_FLAGS_SIGN_RSA4096 0x00000020
#define RK_FLAGS_SIGN_SM2     0x00000030
#define RK_FLAGS_SIGN_ECC     0x00000040

#define RK_FLAGS_ENCRYPTED    0x00001000
#define RK_FLAGS_SIGNED       0x00002000

#pragma pack(push, 1)

enum RK_Boot_Entry_Type_t
{
    RKLOADER_ENTRY_471    = (1 << 0),
    RKLOADER_ENTRY_472    = (1 << 1),
    RKLOADER_ENTRY_LOADER = (1 << 2),
};


struct RK_Boot_Entry_t
{
    uint8_t  m_entry_size;
    RK_Boot_Entry_Type_t m_type;
    uint16_t m_name[20];
    uint32_t m_offset;
    uint32_t m_size;
    uint32_t m_delay;
} ;


struct RK_Boot_Time_t
{
    uint16_t m_year;
    uint8_t  m_month;
    uint8_t  m_day;
    uint8_t  m_hour;
    uint8_t  m_minute;
    uint8_t  m_second;
};


struct RK_Boot_Header_t
{
    uint32_t m_magic;  // 'LDR '
    uint16_t m_size;
    uint32_t m_version;
    uint32_t m_merger_version;
    RK_Boot_Time_t m_release_time;
    uint32_t m_chiptype;
    uint8_t  m_code471_num;
    uint32_t m_code471_offset;
    uint8_t  m_code471_size;
    uint8_t  m_code472_num;
    uint32_t m_code472_offset;
    uint8_t  m_code472_size;
    uint8_t  m_loader_num;
    uint32_t m_loader_offset;
    uint8_t  m_loader_size;
    uint8_t  m_sign_flag;
    uint8_t  m_rc4_flag;
    uint8_t  m_reserved[57];
};

//  RK_BootImage

struct RK_BootImage_KeyInfo_t
{
	uint8_t m_modulus[512];
	uint8_t m_exponent[16];
	uint8_t m_NP[32];
};


struct RK_BootImage_Entry_t
{
    uint16_t m_offset_lba;
    uint16_t m_size_lba;
    uint32_t m_address;
    uint32_t m_flags;
    uint32_t m_counter;
    uint8_t  _reserved[8];
    uint8_t  m_hash[64];
};


struct RK_BootImage_Header_t
{
	struct
	{
		uint32_t m_magic; // 'RKNS' or 'RKSS'
		uint32_t _reserved0;
		uint16_t m_totalWords; // Number of words before signature
		uint16_t m_count_entry;
		uint32_t m_flags;
		uint32_t _0x0010;
		uint16_t m_rollbackVersion;
		uint16_t m_rollbackVersionOTP;
        uint64_t m_counter;
		uint8_t _0x0020[16];
		uint32_t MediaFlag; // Used for enabling fast mode
		uint8_t _0x0034[36];
		uint32_t ImageArguments[8];
		RK_BootImage_Entry_t m_entry[4];
		uint8_t _0x01C8[40];
		RK_BootImage_KeyInfo_t m_key;
		uint8_t _0x0450[464];
	}header;
	uint8_t m_signature[512]; //or hash RKNS
};

#pragma pack(pop)
