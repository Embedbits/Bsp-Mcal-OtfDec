/**
 * \author Mr.Nobody
 * \file OtfDec_Types.h
 * \ingroup OtfDec
 * \brief OtfDec module global types definition
 *
 * This file contains the types definitions used across the module and are
 * available for other modules through Port file.
 *
 */

/**
 * \defgroup OtfDec OtfDec
 * \brief OtfDec module
 */

#ifndef OTFDEC_OTFDEC_TYPES_H
#define OTFDEC_OTFDEC_TYPES_H
/* ============================== INCLUDES ================================== */
#include "stdint.h"                         /* Module types definition        */
#include "Stm32.h"                          /* Device features (OTFDEC1/2)    */
/* ========================== SYMBOLIC CONSTANTS ============================ */

/** Null pointer definition */
#define OTFDEC_NULL_PTR                     ( ( void* ) 0u )

/** Granularity of the region definition in bytes (start and end of a region are aligned to it) */
#define OTFDEC_REGION_GRANULARITY           ( 4096u )

/** Mask of the bits of a region address which are below the granularity */
#define OTFDEC_REGION_GRANULARITY_MASK      ( OTFDEC_REGION_GRANULARITY - 1u )

/** Size of the AES key of a region in bytes (128 bits) */
#define OTFDEC_KEY_SIZE                     ( 16u )

/** Size of the application nonce of a region in bytes (64 bits) */
#define OTFDEC_NONCE_SIZE                   ( 8u )

/* ============================== TYPEDEFS ================================== */

/** \brief Type signaling major version of SW module */
typedef uint8_t otfDec_MajorVersion_t;


/** \brief Type signaling minor version of SW module */
typedef uint8_t otfDec_MinorVersion_t;


/** \brief Type signaling patch version of SW module */
typedef uint8_t otfDec_PatchVersion_t;


/** \brief Type signaling actual version of SW module */
typedef struct
{
    otfDec_MajorVersion_t Major; /**< Major version */
    otfDec_MinorVersion_t Minor; /**< Minor version */
    otfDec_PatchVersion_t Patch; /**< Patch version */
}   otfDec_ModuleVersion_t;


/** Function status enumeration */
typedef enum
{
    OTFDEC_FUNCTION_INACTIVE = 0u, /**< Function status is inactive */
    OTFDEC_FUNCTION_ACTIVE         /**< Function status is active   */
}   otfDec_FunctionState_t;


/** Enumeration used to signal request processing state */
typedef enum
{
    OTFDEC_REQUEST_ERROR = 0u, /**< Processing request failed  */
    OTFDEC_REQUEST_OK          /**< Processing request succeed */
}   otfDec_RequestState_t;


/** Flag states enumeration */
typedef enum
{
    OTFDEC_FLAG_INACTIVE = 0u, /**< Inactive flag state */
    OTFDEC_FLAG_ACTIVE         /**< Active flag state   */
}   otfDec_FlagState_t;


/** \brief Interrupt priority type definition */
typedef uint32_t otfDec_IrqPrio_t;


/** \brief Type used to store an address of the external memory window (AHB address) */
typedef uint32_t otfDec_Address_t;


/** \brief Type used to store the firmware version of a region (a part of the counter of the cipher) */
typedef uint16_t otfDec_Version_t;


/** \brief Type used to store the 8-bit CRC of a region key (the public key information) */
typedef uint8_t otfDec_Crc_t;


/**
 * \brief Engines of the device line, one per Octo-SPI interface (hardware restricted list).
 *
 * \note OTFDEC1 decrypts the reads of OCTOSPI1 (STM32H533, H553, H573, H5F4, H5F5), OTFDEC2 the reads
 *       of OCTOSPI2 (STM32H5F4, H5F5). A line without the engine has an empty list.
 */
typedef enum
{
#if defined(OTFDEC1)
    OTFDEC_PERIPH_1 = 0u, /**< Engine in front of the OCTOSPI1 interface */
#endif
#if defined(OTFDEC2)
    OTFDEC_PERIPH_2     , /**< Engine in front of the OCTOSPI2 interface */
#endif
    OTFDEC_PERIPH_CNT     /**< Count of engines of the device            */
}   otfDec_PeriphId_t;


/** \brief Regions of an engine (the same four regions on every engine) */
typedef enum
{
    OTFDEC_REGION_1 = 0u, /**< Region 1 */
    OTFDEC_REGION_2     , /**< Region 2 */
    OTFDEC_REGION_3     , /**< Region 3 */
    OTFDEC_REGION_4     , /**< Region 4 */
    OTFDEC_REGION_CNT     /**< Count of regions of an engine */
}   otfDec_RegionId_t;


/**
 * \brief Operating mode of a region.
 *
 * \note The mode is written before the key. A change of the mode of the hardware clears the key
 *       of the region.
 */
typedef enum
{
    OTFDEC_MODE_DEFAULT = 0u, /**< Every read (instruction fetch or data read) is decrypted                    */
    OTFDEC_MODE_ENHANCED    , /**< Execute only: proprietary layer on top of AES, a data read gives no plain text */
    OTFDEC_MODE_CNT           /**< Count of operating modes                                                    */
}   otfDec_Mode_t;


/** \brief State of a region */
typedef enum
{
    OTFDEC_REGION_DISABLED = 0u, /**< Decryption of the region is disabled                          */
    OTFDEC_REGION_ACTIVE       , /**< Decryption of the region is enabled, the configuration is open */
    OTFDEC_REGION_LOCKED         /**< The configuration of the region is locked until the reset      */
}   otfDec_RegionState_t;


/** \brief Lock of a region (set once, cleared by the reset of the engine only) */
typedef enum
{
    OTFDEC_LOCK_NONE = 0u, /**< Nothing is locked                                                  */
    OTFDEC_LOCK_KEY      , /**< The key is locked (the key CRC stays), the configuration is open     */
    OTFDEC_LOCK_CONFIG     /**< The configuration is locked (the lock of the configuration locks the key too) */
}   otfDec_LockState_t;


/**
 * \brief Errors reported by the engine (bit mask).
 *
 * The hardware reports an error of the engine, not of a region.
 */
typedef enum
{
    OTFDEC_ERROR_NONE         = 0x00u, /**< No error                                                              */
    OTFDEC_ERROR_SECURITY     = 0x01u, /**< Illegal access to a key or a locked configuration                     */
    OTFDEC_ERROR_EXECUTE_ONLY = 0x02u, /**< Data read of an execute-only region, or execution during the encryption */
    OTFDEC_ERROR_KEY          = 0x04u, /**< Read of an enabled region with the key missing or not loaded properly */
    OTFDEC_ERROR_ALL          = 0x07u  /**< All errors                                                            */
}   otfDec_Error_t;


/**
 * \brief Error callback type (called from interrupt, or from \ref OtfDec_Task).
 *
 * \param periphId  [in]: Engine which reports the error
 * \param errorMask [in]: Errors reported by the hardware (\ref otfDec_Error_t bit mask)
 */
typedef void ( otfDec_ErrorIsr_t )( otfDec_PeriphId_t periphId, otfDec_Error_t errorMask );


/** \brief Type used to store OtfDec configuration of an engine */
typedef struct
{
    /** Engine to initialize */
    otfDec_PeriphId_t   PeriphId;

    /** Error callback, \ref OTFDEC_NULL_PTR - interrupt not used (the errors are polled by \ref OtfDec_Task) */
    otfDec_ErrorIsr_t  *ErrorIsr;

    /** Interrupt priority (0 - highest priority), used when the error callback is configured */
    otfDec_IrqPrio_t    IrqPriority;
}   otfDec_Config_t;


/**
 * \brief Description of a region.
 *
 * Byte order of the key and the nonce, the same as of the data of the offline encryption tool:
 * - Key[ 0 ] is the most significant byte of the 128-bit AES key (KEY[127:120]), Key[ 15 ] the least
 *   significant (KEY[7:0]), the key as written in the AES test vectors.
 * - Nonce[ 0 ] is the most significant byte of the 64-bit nonce (NONCE[63:56]), Nonce[ 7 ] the least
 *   significant (NONCE[7:0]).
 */
typedef struct
{
    /** First address of the region, aligned to \ref OTFDEC_REGION_GRANULARITY */
    otfDec_Address_t    StartAddress;

    /** Last address of the region (inclusive), the last byte of a 4096 byte block (low 12 bits set) */
    otfDec_Address_t    EndAddress;

    /** 128-bit AES key (the module does not keep it, the application clears its copy) */
    uint8_t             Key[ OTFDEC_KEY_SIZE ];

    /** 64-bit application nonce */
    uint8_t             Nonce[ OTFDEC_NONCE_SIZE ];

    /** Firmware version of the image (a part of the counter of the cipher) */
    otfDec_Version_t    Version;

    /** Operating mode of the region */
    otfDec_Mode_t       Mode;
}   otfDec_RegionConfig_t;

/* ========================== EXPORTED VARIABLES ============================ */

/* ========================= EXPORTED FUNCTIONS ============================= */


#endif /* OTFDEC_OTFDEC_TYPES_H */
