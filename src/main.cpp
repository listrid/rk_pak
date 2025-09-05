#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "rk_headers.h"
#include "rk_crc.h"
#include "sha256.h"

static void* LoadAlignedLBA(const char* pFilename, size_t& sizeData)
{
    size_t size;
    FILE* fp = fopen(pFilename, "rb");
    if(!fp)
    {
        printf("File %s error open!\n", pFilename);
        return NULL;
    }

    fseek(fp, 0, SEEK_END);
    size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if(!size)
    {
        printf("File %s is empty!\n", pFilename);
        fclose(fp);
        return NULL;
    }

    size_t alignedSize = (size + 4096 - 1) & ~(4096 - 1); // 512, 1024, 2048, 4096 - flash page size
    void* buf = calloc(1, alignedSize);
    if(!buf)
    {
        printf("Failed to allocate memory!\n");
        fclose(fp);
        return NULL;
    }
    if(fread(buf, 1, size, fp) != size)
    {
        printf("Failed to read file %s !\n", pFilename);
        free(buf);
        fclose(fp);
        return NULL;
    }
    sizeData = alignedSize;
    fclose(fp);
    return buf;
}

static inline uint32_t __get_unaligned_be32(const uint8_t* p) { return (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | (p[3] << 0); }

static void str2wide(const char* str, uint16_t* wide)
{
    for(size_t i = 0; str[i]; i++)
        wide[i] = uint8_t(str[i]);
}


static void* gen_RKNS(const char* nameDDR, const char* namePROG, size_t& sizeOutData)
{
    RK_BootImage_Header_t Header;
    void* p471Image;
    void* p472Image;
    size_t size471;
    size_t size472;
    p471Image = LoadAlignedLBA(nameDDR, size471);
    if(!p471Image)
        return NULL;
    p472Image = LoadAlignedLBA(namePROG, size472);
    if(!p472Image)
    {
        free(p471Image);
        return NULL;
    }

    memset(&Header, 0, sizeof(Header));
    Header.header.m_magic = RK_MAGIC_IMAGE_NS;
    Header.header.m_flags = RK_FLAGS_HASH_SHA256;
    Header.header.m_totalWords = sizeof(Header.header)/sizeof(uint32_t);// /4;
    Header.header.m_count_entry = 2;

    Header.header.m_entry[0].m_offset_lba = sizeof(Header) / RK_LBA_SIZE;
    Header.header.m_entry[0].m_size_lba   = (uint16_t)(size471 / RK_LBA_SIZE);
    Header.header.m_entry[0].m_address = ~0;
    Header.header.m_entry[0].m_counter = 1;
    sha256_easy_hash(p471Image, size471, Header.header.m_entry[0].m_hash);

    Header.header.m_entry[1].m_offset_lba = Header.header.m_entry[0].m_offset_lba + Header.header.m_entry[0].m_size_lba;
    Header.header.m_entry[1].m_size_lba   = (uint16_t)(size472 / RK_LBA_SIZE);
    Header.header.m_entry[1].m_address = ~0;
    Header.header.m_entry[1].m_counter = 2;
    sha256_easy_hash(p472Image, size472, Header.header.m_entry[1].m_hash);

    sha256_easy_hash((uint8_t*)&Header.header, sizeof(Header.header), Header.m_signature);

    sizeOutData = sizeof(Header) + size471 + size472;

    uint8_t* buf = (uint8_t*)malloc(sizeOutData);
    memcpy(buf, &Header, sizeof(Header));
    memcpy(buf + sizeof(Header), p471Image, size471);
    memcpy(buf + sizeof(Header) + size471, p472Image, size472);
    free(p472Image);
    free(p471Image);
    return buf;
}


static int build_flash(int argc, char* argv[])
{
    const char* nameUSB  = NULL;
    const char* nameDDR  = NULL;
    const char* nameBOOT = NULL;
    const char* nameOut  = NULL;
    uint32_t chip = ~0;
    for(int i = 0; i+1 < argc; i += 2)
    {
        if(!strcmp(argv[i], "--chip") || !strcmp(argv[i], "-c"))
        {
            size_t len = strlen(argv[i+1]);
            if(len == 4)
            {
                chip = __get_unaligned_be32((uint8_t*)argv[i+1]);
            }else{
                chip = strtoul(argv[i+1], NULL, 0);
            }
            continue;
        }
        if(!strcmp(argv[i], "--sram") || !strcmp(argv[i], "-s"))
        {
            nameDDR = argv[i+1];
            continue;
        }
        if(!strcmp(argv[i], "--usbplug") || !strcmp(argv[i], "-u"))
        {
            nameUSB = argv[i+1];
            continue;
        }
        if(!strcmp(argv[i], "--boot") || !strcmp(argv[i], "-b"))
        {
            nameBOOT = argv[i+1];
            continue;
        }
        if(!strcmp(argv[i], "--out") || !strcmp(argv[i], "-o"))
        {
            nameOut = argv[i+1];
            continue;
        }
        printf("incorrect param %s \r\n", argv[i]);
        return -1;
    }
    if(chip == ~0)
    {
        printf("Not found param '--chip'\r\n");
        return -1;
    }
    if(chip < 0xFFFF)
    {
        printf("Incorrect param '--chip'\r\n");
        return -1;
    }
    if(!nameDDR)
    {
        printf("Not found param '--sram'\r\n");
        return -1;
    }
    if(!nameUSB)
    {
        printf("Not found param '--usbplug'\r\n");
        return -1;
    }
    if(!nameBOOT)
    {
        printf("Not found param '--boot'\r\n");
        return -1;
    }

    if(!nameOut)
    {
        printf("Not found param '--out'\r\n");
        return -1;
    }

    size_t sizeFlash;
    void* dataFlash = gen_RKNS(nameDDR, nameBOOT, sizeFlash);
    if(!dataFlash)
        return -1;

    size_t sizeLoader;
    void* dataLoader = gen_RKNS(nameDDR, nameUSB, sizeLoader);
    if(!dataLoader)
        return -1;

    time_t currentTime = time(0);
    struct tm* localTime = localtime(&currentTime);

    size_t   sizeData = sizeFlash + sizeLoader + sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*6 + sizeof(uint32_t);
    uint8_t* data = (uint8_t*)calloc(1, sizeData);

    RK_BootImage_Header_t* loader_Header = (RK_BootImage_Header_t*)dataLoader;
    RK_BootImage_Header_t* flash_Header = (RK_BootImage_Header_t*)dataFlash;


    RK_Boot_Header_t* header = (RK_Boot_Header_t*)data;
    RK_Boot_Entry_t* entry  = (RK_Boot_Entry_t*)&data[sizeof(RK_Boot_Header_t)];

    header->m_magic = 0x2052444C; // 'LDR '
    header->m_size  = sizeof(RK_Boot_Header_t);
    header->m_version = 0x00000101;
    header->m_merger_version = 0x01000000;

    header->m_release_time.m_year   = localTime->tm_year + 1900;
    header->m_release_time.m_month  = localTime->tm_mon + 1;
    header->m_release_time.m_day    = localTime->tm_mday;
    header->m_release_time.m_hour   = localTime->tm_hour;
    header->m_release_time.m_minute = localTime->tm_min;
    header->m_release_time.m_second = localTime->tm_sec;

    header->m_chiptype = 0x33353046;//350F
    header->m_code471_num    = 2;
    header->m_code471_offset = sizeof(RK_Boot_Header_t);
    header->m_code471_size   = sizeof(RK_Boot_Entry_t);
    header->m_code472_num    = 1;
    header->m_code472_offset = sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*2;
    header->m_code472_size   = sizeof(RK_Boot_Entry_t);
    header->m_loader_num     = 3;
    header->m_loader_offset  = sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*3;
    header->m_loader_size    = sizeof(RK_Boot_Entry_t);
    header->m_sign_flag = 0;
    header->m_rc4_flag  = 0;

    entry[0].m_entry_size = sizeof(RK_Boot_Entry_t);
    entry[0].m_type = RK_Boot_Entry_Type_t::RKLOADER_ENTRY_471;
    str2wide("UsbHead", entry[0].m_name);
    entry[0].m_offset = sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*6;
    entry[0].m_size   = sizeof(RK_BootImage_Header_t);
    entry[0].m_delay  = 0;

    entry[1].m_entry_size = sizeof(RK_Boot_Entry_t);
    entry[1].m_type = RK_Boot_Entry_Type_t::RKLOADER_ENTRY_471;
    str2wide("DDR_Init", entry[1].m_name);
    entry[1].m_offset = entry[0].m_offset + entry[0].m_size;
    entry[1].m_size   = loader_Header->header.m_entry[0].m_size_lba * RK_LBA_SIZE;
    entry[1].m_delay  = 0;

    entry[2].m_entry_size = sizeof(RK_Boot_Entry_t);
    entry[2].m_type = RK_Boot_Entry_Type_t::RKLOADER_ENTRY_472;
    str2wide("DDR_Prog", entry[2].m_name);
    entry[2].m_offset = entry[1].m_offset + entry[1].m_size;
    entry[2].m_size   = loader_Header->header.m_entry[1].m_size_lba * RK_LBA_SIZE;
    entry[2].m_delay  = 0;

    entry[3].m_entry_size = sizeof(RK_Boot_Entry_t);
    entry[3].m_type = RK_Boot_Entry_Type_t::RKLOADER_ENTRY_LOADER;
    str2wide("FlashHead", entry[3].m_name);
    entry[3].m_offset = entry[2].m_offset + entry[2].m_size;
    entry[3].m_size   = sizeof(RK_BootImage_Header_t);
    entry[3].m_delay  = 0;

    entry[4].m_entry_size = sizeof(RK_Boot_Entry_t);
    entry[4].m_type = RK_Boot_Entry_Type_t::RKLOADER_ENTRY_LOADER;
    str2wide("FlashData", entry[4].m_name);
    entry[4].m_offset = entry[3].m_offset + entry[3].m_size;
    entry[4].m_size   = flash_Header->header.m_entry[0].m_size_lba * RK_LBA_SIZE;
    entry[4].m_delay  = 0;

    entry[5].m_entry_size = sizeof(RK_Boot_Entry_t);
    entry[5].m_type = RK_Boot_Entry_Type_t::RKLOADER_ENTRY_LOADER;
    str2wide("FlashBoot", entry[5].m_name);
    entry[5].m_offset = entry[4].m_offset + entry[4].m_size;
    entry[5].m_size   = flash_Header->header.m_entry[1].m_size_lba * RK_LBA_SIZE;
    entry[5].m_delay  = 0;

    memcpy(data + sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*6, dataLoader, sizeLoader);
    memcpy(data + sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*6 + sizeLoader, dataFlash, sizeFlash);
    free(dataLoader);
    free(dataFlash);

    uint32_t crc = rk_crc32(0, data, sizeData - sizeof(uint32_t));
    memcpy(data + sizeData - sizeof(uint32_t), &crc, sizeof(uint32_t));

    int ret = 0;
    FILE* fp = fopen(nameOut, "wb");
    if(!fp)
    {
        printf("Failed create file %s !\n", nameOut);
        ret = -1;
    }else{
        if(fwrite(data, 1, sizeData, fp) != sizeData)
        {
            printf("Failed write file %s !\n", nameOut);
            ret = -1;
        }
        fclose(fp);
    }
    free(data);
    return ret;
}


static int build_ram(int argc, char* argv[], bool isRaw)
{
    const char* nameDDR = NULL;
    const char* namePROG = NULL; 
    const char* nameOut = NULL;
    uint32_t chip = ~0;
    for(int i = 0; i+1 < argc; i += 2 )
    {
        if(!isRaw)
        {
            if(!strcmp(argv[i], "--chip") || !strcmp(argv[i], "-c"))
            {
                size_t len = strlen(argv[i+1]);
                if(len == 4)
                {
                    chip = __get_unaligned_be32((uint8_t*)argv[i+1]);
                }else{
                    chip = strtoul(argv[i+1], NULL, 0);
                }
                continue;
            }
        }
        if(!strcmp(argv[i], "--sram") || !strcmp(argv[i], "-s"))
        {
            nameDDR = argv[i+1];
            continue;
        }
        if(!strcmp(argv[i], "--boot") || !strcmp(argv[i], "-b"))
        {
            namePROG = argv[i+1];
            continue;
        }
        if(!strcmp(argv[i], "--out") || !strcmp(argv[i], "-o"))
        {
            nameOut = argv[i+1];
            continue;
        }
        printf("incorrect param %s \r\n", argv[i]);
        return -1;
    }
    if(!isRaw)
    {
        if(chip == ~0)
        {
            printf("Not found param '--chip'\r\n");
            return -1;
        }
        if(chip < 0xFFFF)
        {
            printf("Incorrect param '--chip'\r\n");
            return -1;
        }
    }
    if(!nameDDR)
    {
        printf("Not found param '--sram'\r\n");
        return -1;
    }
    if(!namePROG)
    {
        printf("Not found param '--boot'\r\n");
        return -1;
    }
    if(!nameOut)
    {
        printf("Not found param '--out'\r\n");
        return -1;
    }
    size_t sizeData;
    void* data = gen_RKNS(nameDDR, namePROG, sizeData);
    if(!data)
        return -1;

    if(!isRaw)
    {
        time_t currentTime = time(0);
        struct tm* localTime = localtime(&currentTime);

        size_t   newSize = sizeData + sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*3 + sizeof(uint32_t);
        uint8_t* newData = (uint8_t*)calloc(1, newSize);

        RK_BootImage_Header_t* RKNS_Header = (RK_BootImage_Header_t*)data;

        RK_Boot_Header_t* header = (RK_Boot_Header_t*)newData;
        RK_Boot_Entry_t*  entry  = (RK_Boot_Entry_t*)&newData[sizeof(RK_Boot_Header_t)];

        header->m_magic = 0x2052444C; // 'LDR '
        header->m_size  = sizeof(RK_Boot_Header_t);
        header->m_version = 0x00000101;
        header->m_merger_version = 0x01000000;

        header->m_release_time.m_year   = localTime->tm_year + 1900;
        header->m_release_time.m_month  = localTime->tm_mon + 1;
        header->m_release_time.m_day    = localTime->tm_mday;
        header->m_release_time.m_hour   = localTime->tm_hour;
        header->m_release_time.m_minute = localTime->tm_min;
        header->m_release_time.m_second = localTime->tm_sec;

        header->m_chiptype       = chip;
        header->m_code471_num    = 2;
        header->m_code471_offset = sizeof(RK_Boot_Header_t);
        header->m_code471_size   = sizeof(RK_Boot_Entry_t);
        header->m_code472_num    = 1;
        header->m_code472_offset = sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*2;
        header->m_code472_size   = sizeof(RK_Boot_Entry_t);
        header->m_loader_num     = 0;
        header->m_loader_offset  = 0;// sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*3;
        header->m_loader_size    = 0;// sizeof(RK_Boot_Entry_t);
        header->m_sign_flag = 0;
        header->m_rc4_flag  = 0;


        entry[0].m_entry_size = sizeof(RK_Boot_Entry_t);
        entry[0].m_type = RK_Boot_Entry_Type_t::RKLOADER_ENTRY_471;
        str2wide("UsbHead", entry[0].m_name);
        entry[0].m_offset = sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*3;
        entry[0].m_size   = sizeof(RK_BootImage_Header_t);
        entry[0].m_delay  = 0;

        entry[1].m_entry_size = sizeof(RK_Boot_Entry_t);
        entry[1].m_type = RK_Boot_Entry_Type_t::RKLOADER_ENTRY_471;
        str2wide("DDR_Init", entry[1].m_name);
        entry[1].m_offset = entry[0].m_offset + entry[0].m_size;
        entry[1].m_size   = RKNS_Header->header.m_entry[0].m_size_lba * RK_LBA_SIZE;

        entry[2].m_entry_size = sizeof(RK_Boot_Entry_t);
        entry[2].m_type = RK_Boot_Entry_Type_t::RKLOADER_ENTRY_472;
        str2wide("DDR_Prog", entry[2].m_name);
        entry[2].m_offset = entry[1].m_offset + entry[1].m_size;
        entry[2].m_size   = RKNS_Header->header.m_entry[1].m_size_lba * RK_LBA_SIZE;

        memcpy(newData + sizeof(RK_Boot_Header_t) + sizeof(RK_Boot_Entry_t)*3, data, sizeData);
        uint32_t crc = rk_crc32(0, newData, newSize - sizeof(uint32_t));
        memcpy(newData + newSize - sizeof(uint32_t), &crc, sizeof(uint32_t));
        free(data);
        data     = newData;
        sizeData = newSize;
    }
    int ret = 0;
    FILE* fp = fopen(nameOut, "wb");
    if(!fp)
    {
        printf("Failed create file %s !\n", nameOut);
        ret = -1;
    }else{
        if(fwrite(data, 1, sizeData, fp) != sizeData)
        {
            printf("Failed write file %s !\n", nameOut);
            ret = -1;
        }
        fclose(fp);
    }
    free(data);
    return ret;
}


static void print_usage()
{
    printf("rk_pak - https://github.com/listrid/rk_pak\r\n");
    printf("usage:\r\n");
    printf("    rk_pak raw --sram <file> --boot <file> -o <out_file>\r\n");
    printf("    rk_pak ram --chip <name> --sram <file> --boot <file> -o <out_file>\r\n");
    printf("    rk_pak flash --chip <name> --sram <file> --usbplug <file> --boot <file> -o <file>\r\n");
    printf("\r\n");
    printf("info:\r\n");
    printf("   -c, --chip     chip name (4 chars or hex number)\r\n");
    printf("   -s, --sram     init ddr file name\r\n");
    printf("   -b, --boot     program file name\r\n");
    printf("   -u, --usbplug  usbplug file name\r\n");
    printf("   -0, --out      output file name\r\n");

}


int main(int argc, char* argv[])
{
    if(argc < 2)
    {
        print_usage();
        return 0;
    }
    for(int i = 0; i < argc; i++)
    {
        if(!strcmp(argv[i], "-h") || !strcmp(argv[i], "-help"))
        {
            print_usage();
            return 0;
        }
    }
    if(strcmp(argv[1], "raw") == 0)
        return build_ram(argc-2, &argv[2], true);
    if(strcmp(argv[1], "ram") == 0)
        return build_ram(argc-2, &argv[2], false);
    if(strcmp(argv[1], "flash") == 0)
        return build_flash(argc-2, &argv[2]);
    printf("Incorrect param '%s' \r\n", argv[1]);
	return -1;
}

