/**
 * \author Mr.Nobody
 * \file OtfDec.c
 * \ingroup OtfDec
 * \brief OtfDec module common functionality
 *
 * # Introduction #
 * The on-the-fly decryption engine (OTFDEC) sits between the AHB bus and the memory-mapped window of
 * an Octo-SPI interface and decrypts the reads of up to four regions with AES-128 in the counter mode.
 * The engine is configured per region: the key (write only), the nonce, the firmware version, the mode
 * and the address range. The caller describes a region by \ref otfDec_RegionConfig_t, the module writes
 * it in the order the hardware requires and checks the result.
 *
 * # Counter of the cipher #
 * The counter block of the AES for the 16-byte block at the address A of the region x (1 - 4) is
 * <tt>NONCE[63:0] || 0x0000 || VERSION[15:0] || 0b00 || ( x - 1 ) || A[31:4]</tt>, the keystream block
 * is XORed with the cipher text. The offline tool encrypts the image with the same key, nonce, version
 * and the physical address of the block, a change of any of them gives a different keystream. The key,
 * the nonce and the version must not stay the same for two different images in the same region.
 *
 * # Region configuration #
 * Sequence of \ref OtfDec_Set_RegionConfig (the region is disabled and not locked):
 * - the mode and the version (the hardware clears the key when the mode changes),
 * - the key, KEYR0 first, KEYR3 last (the hardware computes the key CRC from this sequence),
 * - the key CRC is read and compared with the CRC the module computed from the key (the algorithm of
 *   the reference manual): a mismatch means a wrong key was loaded and the region stays disabled,
 * - the address range and the nonce, each verified by read-back.
 * The key is held in the registers only: the module copies it to words on the stack, writes it and
 * clears the copy before it returns. The caller clears its own copy.
 *
 * # Secure and nonsecure state #
 * When TrustZone is enabled in the product, the registers of the engine are writable by secure code only
 * (a nonsecure write is discarded and reported by the GTZC). The module is built either for the secure
 * state (the compiler defines __ARM_FEATURE_CMSE as 3) or for the nonsecure state (the default of the
 * project builds). A nonsecure build asks the Flash module for the TrustZone state when the engine is
 * initialized: with TrustZone disabled the registers are writable, otherwise the functions which write
 * a register (the configuration, the activation, the lock, the interrupt enable) return
 * \ref OTFDEC_REQUEST_ERROR. The functions which only read (the state, the key CRC, the lock state,
 * the interrupt priority) stay available. The assignment of the engine to the secure world is done
 * with the Gtzc module by the application.
 *
 * # Deinitialization #
 * The decryption runs in the path of the memory-mapped reads, the module therefore does not disable the
 * clock of the engine, the regions and their locks stay as they are (a locked region cannot be changed
 * until the reset). \ref OtfDec_Deinit disables the interrupt and removes the callback.
 *
 */
/* ============================== INCLUDES ================================== */
#include "OtfDec.h"                         /* Self include                   */
#include "OtfDec_Port.h"                    /* Own port file include          */
#include "OtfDec_Types.h"                   /* Module types definitions       */
#include "OtfDec_Reg.h"                     /* Register access                */
#include "Flash_Port.h"                     /* TrustZone state                */
#include "Nvic_Port.h"                      /* NVIC handler functionality     */
#include "Rcc_Port.h"                       /* RCC handler functionality      */
/* ========================== SYMBOLIC CONSTANTS ============================ */

/** Value of major version of SW module */
#define OTFDEC_MAJOR_VERSION                ( 0u )

/** Value of minor version of SW module */
#define OTFDEC_MINOR_VERSION                ( 1u )

/** Value of patch version of SW module */
#define OTFDEC_PATCH_VERSION                ( 0u )

/** Default interrupt priority used by \ref OtfDec_Get_DefaultConfig */
#define OTFDEC_DEFAULT_IRQ_PRIO             ( 0u )

#if defined(OTFDEC1)
/** Size of the memory-mapped window of an Octo-SPI interface (the engine uses the address bits 27:0) */
#define OTFDEC_WINDOW_SIZE                  ( 0x10000000u )

/** Bits per byte, used for the packing of the bytes of the key and the nonce to words */
#define OTFDEC_BITS_PER_BYTE                ( 8u )

/** Number of bytes of a word */
#define OTFDEC_WORD_SIZE                    ( 4u )

/** Number of bits of a word */
#define OTFDEC_WORD_BITS                    ( 32u )

/** Polynomial of the key CRC (x^7 + x^2 + x + 1) */
#define OTFDEC_CRC_POLY                     ( 0x07u )

/** Value the CRC is XORed with after every word of the key */
#define OTFDEC_CRC_FINAL_XOR                ( 0x55u )

/** Words which the words of the key are XORed with in the CRC calculation (reference manual) */
#define OTFDEC_CRC_STROBE_0                 ( 0xAA55AA55u )
#define OTFDEC_CRC_STROBE_1                 ( 0x00000003u )
#define OTFDEC_CRC_STROBE_2                 ( 0x00000018u )
#define OTFDEC_CRC_STROBE_3                 ( 0x000000C0u )

/** Mask of the 8-bit CRC */
#define OTFDEC_CRC_MASK                     ( 0xFFu )

/** Bit of the 8-bit CRC which is shifted out */
#define OTFDEC_CRC_MSB_SHIFT                ( 7u )

/** Positions of the CRC and the strobe in the word which the CRC is XORed with, words 1 - 3 of the key */
#define OTFDEC_CRC_HIGH_SHIFT               ( 16u )
#define OTFDEC_CRC_STROBE_HIGH_SHIFT        ( 24u )
#define OTFDEC_CRC_STROBE_LOW_SHIFT         ( 8u )

/* ============================== TYPEDEFS ================================== */

/** \brief Constant data of an engine */
typedef struct
{
    rcc_PeriphId_t         RccId;       /**< Clock of the engine                                  */
    nvic_PeriphIrqList_t   IrqId;       /**< Interrupt of the engine                              */
    nvic_IsrCallback_t     IsrHandler;  /**< Interrupt handler of the engine                      */
    otfDec_Address_t       WindowStart; /**< First address of the memory-mapped window of the interface */
}   otfDec_PeriphInfo_t;


/** \brief Runtime data of an engine */
typedef struct
{
    otfDec_FunctionState_t InitState;  /**< Engine is initialized (set by OtfDec_Init)                     */
    otfDec_FunctionState_t WriteState; /**< The registers of the engine are writable (secure or no TrustZone) */
    otfDec_ErrorIsr_t     *ErrorIsr;   /**< Error callback                                                 */
}   otfDec_RuntimeData_t;

/* ======================== FORWARD DECLARATIONS ============================ */

static otfDec_RequestState_t    OtfDec_Check_Initialized    ( otfDec_PeriphId_t periphId );
static otfDec_RequestState_t    OtfDec_Check_Writable       ( otfDec_PeriphId_t periphId );
static otfDec_RequestState_t    OtfDec_Check_Region         ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId );
static otfDec_RequestState_t    OtfDec_Check_RegionConfig   ( otfDec_PeriphId_t periphId,
                                                              const otfDec_RegionConfig_t * const regionConfig );
static otfDec_RequestState_t    OtfDec_Check_Overlap        ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId,
                                                              otfDec_Address_t startAddress,
                                                              otfDec_Address_t endAddress );

static otfDec_RequestState_t    OtfDec_Set_Hardware         ( const otfDec_Config_t * const otfDecConfig );
static otfDec_RequestState_t    OtfDec_Set_Registers        ( const otfDec_Config_t * const otfDecConfig );
static otfDec_RequestState_t    OtfDec_Set_IsrConfig        ( const otfDec_Config_t * const otfDecConfig );
static otfDec_RequestState_t    OtfDec_Get_WriteState       ( otfDec_FunctionState_t * const writeState );
static void                     OtfDec_Reset_RuntimeData    ( otfDec_PeriphId_t periphId );

static otfDec_RequestState_t    OtfDec_Write_Region         ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId,
                                                              const otfDec_RegionConfig_t * const regionConfig );
static otfDec_RequestState_t    OtfDec_Write_Key            ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId,
                                                              const uint8_t * const key );
static otfDec_Word_t            OtfDec_Pack_Word            ( const uint8_t * const bytes );
static otfDec_Crc_t             OtfDec_Calc_KeyCrc          ( const otfDec_Word_t * const keyWords );

static void                     OtfDec_Process_Irq          ( otfDec_PeriphId_t periphId );
static void                     OtfDec_IsrHandler1          ( void );
#if defined(OTFDEC2)
static void                     OtfDec_IsrHandler2          ( void );
#endif

/* =============================== MACROS =================================== */

/* ========================== EXPORTED VARIABLES ============================ */

/* =========================== LOCAL VARIABLES ============================== */

/** \brief Constant data of the engines, indexed by \ref otfDec_PeriphId_t */
static const otfDec_PeriphInfo_t otfDec_PeriphInfoLut[] =
{
#if defined(OTFDEC1)
    {
        .RccId       = RCC_PERIPH_OTFDEC1,
        .IrqId       = NVIC_PERIPH_IRQ_OTFDEC1,
        .IsrHandler  = OtfDec_IsrHandler1,
        .WindowStart = OCTOSPI1_BASE
    },
#endif
#if defined(OTFDEC2)
    {
        .RccId       = RCC_PERIPH_OTFDEC2,
        .IrqId       = NVIC_PERIPH_IRQ_OTFDEC2,
        .IsrHandler  = OtfDec_IsrHandler2,
        .WindowStart = OCTOSPI2_BASE
    },
#endif
};

_Static_assert( OTFDEC_PERIPH_CNT == ( sizeof( otfDec_PeriphInfoLut ) / sizeof( otfDec_PeriphInfoLut[ 0u ] ) ),
                "OtfDec: otfDec_PeriphInfoLut has incorrect size." );


/** \brief Words of the key CRC calculation which are XORed with the words of the key (reference manual) */
static const otfDec_Word_t otfDec_CrcStrobeLut[ OTFDEC_REG_KEY_WORD_CNT ] =
{
    OTFDEC_CRC_STROBE_0,
    OTFDEC_CRC_STROBE_1,
    OTFDEC_CRC_STROBE_2,
    OTFDEC_CRC_STROBE_3
};


/** \brief Runtime data of the engines */
static volatile otfDec_RuntimeData_t otfDec_RuntimeData[ OTFDEC_PERIPH_CNT ];

#endif /* OTFDEC1 */

/* ========================= EXPORTED FUNCTIONS ============================= */

/**
 * \brief Returns module SW version
 *
 * \return Module SW version
 */
otfDec_ModuleVersion_t OtfDec_Get_ModuleVersion( void )
{
    otfDec_ModuleVersion_t retVersion;

    retVersion.Major = OTFDEC_MAJOR_VERSION;
    retVersion.Minor = OTFDEC_MINOR_VERSION;
    retVersion.Patch = OTFDEC_PATCH_VERSION;

    return ( retVersion );
}


/**
 * \brief Initializes an on-the-fly decryption engine, no region is touched.
 *
 * Sequence: the TrustZone state (Flash, nonsecure build only), the peripheral clock (RCC), interrupt
 * deactivation (NVIC), clear of the interrupt enable bits and of the error flags, interrupt configuration
 * and activation when the error callback is configured. The regions are configured by
 * \ref OtfDec_Set_RegionConfig.
 *
 * \note  A nonsecure build with TrustZone enabled cannot write the registers: the initialization
 *        without the error callback succeeds (the engine can be read), the initialization with the
 *        callback returns \ref OTFDEC_REQUEST_ERROR (its interrupt cannot be enabled).
 *
 * \pre   The configuration has to be valid (an engine of the device line), \ref Flash_Init has to be
 *        done in a nonsecure build. Otherwise \ref OTFDEC_REQUEST_ERROR is returned and nothing is
 *        changed. Failure after the first change (clock, interrupt, mismatch of the read-back)
 *        deinitializes the engine (\ref OtfDec_Deinit) and returns \ref OTFDEC_REQUEST_ERROR.
 *
 * \param otfDecConfig [in]: Pointer to OTFDEC configuration, see \ref otfDec_Config_t. Must not be OTFDEC_NULL_PTR.
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR.
 */
otfDec_RequestState_t OtfDec_Init( const otfDec_Config_t * const otfDecConfig )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    if( ( OTFDEC_NULL_PTR   != otfDecConfig           ) &&
        ( OTFDEC_PERIPH_CNT >  otfDecConfig->PeriphId )    )
    {
        retState = OtfDec_Set_Hardware( otfDecConfig );
    }
    else
    {
        retState = OTFDEC_REQUEST_ERROR;
    }
#else
    (void)otfDecConfig;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Deinitializes an engine.
 *
 * Disables the interrupt (NVIC and the enable bits), clears the error flags and removes the callback.
 * The clock of the engine, the regions and their locks are not touched (see the file description). An
 * engine which is not initialized touches no register.
 *
 * \param periphId [in]: Engine to deinitialize
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR (the
 *         engine is deinitialized anyway).
 */
otfDec_RequestState_t OtfDec_Deinit( otfDec_PeriphId_t periphId )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    if( OTFDEC_PERIPH_CNT > periphId )
    {
        const nvic_RequestState_t nvicState = Nvic_Set_PeriphIrq_Inactive( otfDec_PeriphInfoLut[ periphId ].IrqId );

        retState = OTFDEC_REQUEST_OK;

        if( NVIC_REQUEST_OK != nvicState )
        {
            retState = OTFDEC_REQUEST_ERROR;
        }
        else
        {
            /* Interrupt is deactivated */
        }

        if( ( OTFDEC_FUNCTION_ACTIVE == otfDec_RuntimeData[ periphId ].InitState  ) &&
            ( OTFDEC_FUNCTION_ACTIVE == otfDec_RuntimeData[ periphId ].WriteState )    )
        {
            const otfDec_ErrorMask_t    noIrq    = (otfDec_ErrorMask_t)OTFDEC_ERROR_NONE;
            const otfDec_RequestState_t irqState = OtfDec_Reg_Set_IrqMask( periphId, noIrq );

            OtfDec_Reg_Clear_Errors( periphId, (otfDec_ErrorMask_t)OTFDEC_ERROR_ALL );

            if( OTFDEC_REQUEST_OK != irqState )
            {
                retState = OTFDEC_REQUEST_ERROR;
            }
            else
            {
                /* Interrupt sources are disabled */
            }
        }
        else
        {
            /* Engine is not initialized or its registers are not writable, registers are not touched */
        }

        OtfDec_Reset_RuntimeData( periphId );
    }
    else
    {
        /* Invalid engine, nothing is changed */
        retState = OTFDEC_REQUEST_ERROR;
    }
#else
    (void)periphId;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Main task of module OtfDec
 *
 * The errors of the engine are handled by the interrupt (the engine has no polled work), the task
 * does nothing.
 */
void OtfDec_Task( void )
{
    return;
}


/**
 * \brief Fills configuration structure with default values.
 *
 * Default configuration: the first engine of the device, no callback (interrupt not used),
 * interrupt priority 0.
 *
 * \param otfDecConfig [out]: Pointer to store default configuration. Must not be OTFDEC_NULL_PTR.
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR (also on a
 *         device line without the engine).
 */
otfDec_RequestState_t OtfDec_Get_DefaultConfig( otfDec_Config_t * const otfDecConfig )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    if( OTFDEC_NULL_PTR != otfDecConfig )
    {
        otfDecConfig->PeriphId    = OTFDEC_PERIPH_1;
        otfDecConfig->ErrorIsr    = OTFDEC_NULL_PTR;
        otfDecConfig->IrqPriority = OTFDEC_DEFAULT_IRQ_PRIO;

        retState = OTFDEC_REQUEST_OK;
    }
    else
    {
        retState = OTFDEC_REQUEST_ERROR;
    }
#else
    (void)otfDecConfig;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Configures a region: mode, version, key, range and nonce.
 *
 * Validates the description (alignment to \ref OTFDEC_REGION_GRANULARITY, end above the start, range
 * inside the memory-mapped window of the interface, no overlap with an active region, mode of the list)
 * and writes it (see the file description). The region is left disabled, it is enabled by
 * \ref OtfDec_Set_RegionActive.
 *
 * \pre   The engine is initialized with writable registers, the region is disabled and not locked,
 *        otherwise \ref OTFDEC_REQUEST_ERROR is returned and no register is written. A key CRC mismatch
 *        returns \ref OTFDEC_REQUEST_ERROR and the region stays disabled.
 *
 * \param periphId     [in]: Engine
 * \param regionId     [in]: Region of the engine
 * \param regionConfig [in]: Pointer to the description of the region. Must not be OTFDEC_NULL_PTR.
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR.
 */
otfDec_RequestState_t OtfDec_Set_RegionConfig( otfDec_PeriphId_t periphId,
                                               otfDec_RegionId_t regionId,
                                               const otfDec_RegionConfig_t * const regionConfig )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    retState = OtfDec_Check_Region( periphId, regionId );

    if( OTFDEC_REQUEST_OK == retState )
    {
        retState = OtfDec_Check_Writable( periphId );
    }
    else
    {
        /* Previous step failed */
    }

    if( OTFDEC_REQUEST_OK == retState )
    {
        retState = OtfDec_Check_RegionConfig( periphId, regionConfig );
    }
    else
    {
        /* Previous step failed */
    }

    if( OTFDEC_REQUEST_OK == retState )
    {
        retState = OtfDec_Check_Overlap( periphId, regionId, regionConfig->StartAddress, regionConfig->EndAddress );
    }
    else
    {
        /* Previous step failed */
    }

    if( OTFDEC_REQUEST_OK == retState )
    {
        const otfDec_LockState_t   lockState   = OtfDec_Reg_Get_LockState( periphId, regionId );
        const otfDec_FunctionState_t enableState = OtfDec_Reg_Get_RegionEnable( periphId, regionId );

        if( ( OTFDEC_LOCK_NONE         == lockState   ) &&
            ( OTFDEC_FUNCTION_INACTIVE == enableState )    )
        {
            retState = OtfDec_Write_Region( periphId, regionId, regionConfig );
        }
        else
        {
            /* The region is locked or active, its configuration is not changed */
            retState = OTFDEC_REQUEST_ERROR;
        }
    }
    else
    {
        /* Previous step failed */
    }
#else
    (void)periphId;
    (void)regionId;
    (void)regionConfig;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Enables the decryption of a region.
 *
 * \pre   The engine is initialized with writable registers, the region has a key loaded (key CRC not
 *        zero), its configuration is not locked and its range does not overlap an active region,
 *        otherwise \ref OTFDEC_REQUEST_ERROR is returned and no register is written.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR.
 */
otfDec_RequestState_t OtfDec_Set_RegionActive( otfDec_PeriphId_t periphId,
                                               otfDec_RegionId_t regionId )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    retState = OtfDec_Check_Region( periphId, regionId );

    if( OTFDEC_REQUEST_OK == retState )
    {
        retState = OtfDec_Check_Writable( periphId );
    }
    else
    {
        /* Previous step failed */
    }

    if( OTFDEC_REQUEST_OK == retState )
    {
        const otfDec_LockState_t lockState = OtfDec_Reg_Get_LockState( periphId, regionId );
        const otfDec_Crc_t       keyCrc    = OtfDec_Reg_Get_KeyCrc( periphId, regionId );

        if( ( OTFDEC_LOCK_CONFIG != lockState ) &&
            ( 0u                 != keyCrc    )    )
        {
            retState = OtfDec_Check_Overlap( periphId,
                                             regionId,
                                             OtfDec_Reg_Get_RegionStart( periphId, regionId ),
                                             OtfDec_Reg_Get_RegionEnd( periphId, regionId ) );
        }
        else
        {
            /* The configuration is locked or no key is loaded */
            retState = OTFDEC_REQUEST_ERROR;
        }
    }
    else
    {
        /* Previous step failed */
    }

    if( OTFDEC_REQUEST_OK == retState )
    {
        retState = OtfDec_Reg_Set_RegionEnable( periphId, regionId, OTFDEC_FUNCTION_ACTIVE );
    }
    else
    {
        /* Previous step failed */
    }
#else
    (void)periphId;
    (void)regionId;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Disables the decryption of a region (the configuration and the key stay).
 *
 * \pre   The engine is initialized with writable registers and the configuration of the region is not
 *        locked, otherwise \ref OTFDEC_REQUEST_ERROR is returned and no register is written.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR.
 */
otfDec_RequestState_t OtfDec_Set_RegionInactive( otfDec_PeriphId_t periphId,
                                                 otfDec_RegionId_t regionId )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    retState = OtfDec_Check_Region( periphId, regionId );

    if( OTFDEC_REQUEST_OK == retState )
    {
        retState = OtfDec_Check_Writable( periphId );
    }
    else
    {
        /* Previous step failed */
    }

    if( OTFDEC_REQUEST_OK == retState )
    {
        const otfDec_LockState_t lockState = OtfDec_Reg_Get_LockState( periphId, regionId );

        if( OTFDEC_LOCK_CONFIG != lockState )
        {
            retState = OtfDec_Reg_Set_RegionEnable( periphId, regionId, OTFDEC_FUNCTION_INACTIVE );
        }
        else
        {
            /* The configuration is locked, the decryption cannot be disabled */
            retState = OTFDEC_REQUEST_ERROR;
        }
    }
    else
    {
        /* Previous step failed */
    }
#else
    (void)periphId;
    (void)regionId;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Reads the state of a region.
 *
 * \note  A locked region reports \ref OTFDEC_REGION_LOCKED whether it is enabled or not.
 *
 * \param periphId    [in]:  Engine
 * \param regionId    [in]:  Region of the engine
 * \param regionState [out]: Pointer to store the state. Must not be OTFDEC_NULL_PTR.
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR (the
 *         engine is not initialized, invalid parameter).
 */
otfDec_RequestState_t OtfDec_Get_RegionState( otfDec_PeriphId_t periphId,
                                              otfDec_RegionId_t regionId,
                                              otfDec_RegionState_t * const regionState )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    retState = OtfDec_Check_Region( periphId, regionId );

    if( ( OTFDEC_REQUEST_OK == retState    ) &&
        ( OTFDEC_NULL_PTR   != regionState )    )
    {
        const otfDec_LockState_t     lockState   = OtfDec_Reg_Get_LockState( periphId, regionId );
        const otfDec_FunctionState_t enableState = OtfDec_Reg_Get_RegionEnable( periphId, regionId );

        if( OTFDEC_LOCK_CONFIG == lockState )
        {
            *regionState = OTFDEC_REGION_LOCKED;
        }
        else if( OTFDEC_FUNCTION_ACTIVE == enableState )
        {
            *regionState = OTFDEC_REGION_ACTIVE;
        }
        else
        {
            *regionState = OTFDEC_REGION_DISABLED;
        }
    }
    else
    {
        /* Invalid parameter or the engine is not initialized */
        retState = OTFDEC_REQUEST_ERROR;
    }
#else
    (void)periphId;
    (void)regionId;
    (void)regionState;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Reads the key CRC of a region (the public key information computed by the hardware).
 *
 * \param periphId [in]:  Engine
 * \param regionId [in]:  Region of the engine
 * \param keyCrc   [out]: Pointer to store the CRC, zero as long as no key is loaded. Must not be OTFDEC_NULL_PTR.
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR (the
 *         engine is not initialized, invalid parameter).
 */
otfDec_RequestState_t OtfDec_Get_KeyCrc( otfDec_PeriphId_t periphId,
                                         otfDec_RegionId_t regionId,
                                         otfDec_Crc_t * const keyCrc )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    retState = OtfDec_Check_Region( periphId, regionId );

    if( ( OTFDEC_REQUEST_OK == retState ) &&
        ( OTFDEC_NULL_PTR   != keyCrc   )    )
    {
        *keyCrc = OtfDec_Reg_Get_KeyCrc( periphId, regionId );
    }
    else
    {
        /* Invalid parameter or the engine is not initialized */
        retState = OTFDEC_REQUEST_ERROR;
    }
#else
    (void)periphId;
    (void)regionId;
    (void)keyCrc;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Locks the configuration of a region until the reset of the engine (the key is locked too).
 *
 * The lock cannot be cleared by software, a locked region can be neither changed nor disabled.
 *
 * \pre   The engine is initialized with writable registers and the region has a key loaded (key CRC
 *        not zero), otherwise \ref OTFDEC_REQUEST_ERROR is returned and no register is written.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR.
 */
otfDec_RequestState_t OtfDec_Set_RegionLock( otfDec_PeriphId_t periphId,
                                             otfDec_RegionId_t regionId )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    retState = OtfDec_Check_Region( periphId, regionId );

    if( OTFDEC_REQUEST_OK == retState )
    {
        retState = OtfDec_Check_Writable( periphId );
    }
    else
    {
        /* Previous step failed */
    }

    if( OTFDEC_REQUEST_OK == retState )
    {
        const otfDec_Crc_t keyCrc = OtfDec_Reg_Get_KeyCrc( periphId, regionId );

        if( 0u != keyCrc )
        {
            retState = OtfDec_Reg_Set_ConfigLock( periphId, regionId );
        }
        else
        {
            /* No key is loaded, an empty region is not locked */
            retState = OTFDEC_REQUEST_ERROR;
        }
    }
    else
    {
        /* Previous step failed */
    }
#else
    (void)periphId;
    (void)regionId;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Reads the lock of a region.
 *
 * \param periphId  [in]:  Engine
 * \param regionId  [in]:  Region of the engine
 * \param lockState [out]: Pointer to store the lock state. Must not be OTFDEC_NULL_PTR.
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR (the
 *         engine is not initialized, invalid parameter).
 */
otfDec_RequestState_t OtfDec_Get_LockState( otfDec_PeriphId_t periphId,
                                            otfDec_RegionId_t regionId,
                                            otfDec_LockState_t * const lockState )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    retState = OtfDec_Check_Region( periphId, regionId );

    if( ( OTFDEC_REQUEST_OK == retState  ) &&
        ( OTFDEC_NULL_PTR   != lockState )    )
    {
        *lockState = OtfDec_Reg_Get_LockState( periphId, regionId );
    }
    else
    {
        /* Invalid parameter or the engine is not initialized */
        retState = OTFDEC_REQUEST_ERROR;
    }
#else
    (void)periphId;
    (void)regionId;
    (void)lockState;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Sets the priority of the interrupt of an engine.
 *
 * \param periphId [in]: Engine
 * \param irqPrio  [in]: Interrupt priority (0 - highest priority)
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR (the
 *         engine is not initialized, priority refused by the NVIC).
 */
otfDec_RequestState_t OtfDec_Set_IrqPriority( otfDec_PeriphId_t periphId,
                                              otfDec_IrqPrio_t irqPrio )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    retState = OtfDec_Check_Initialized( periphId );

    if( OTFDEC_REQUEST_OK == retState )
    {
        const nvic_PeriphIrqList_t irqId     = otfDec_PeriphInfoLut[ periphId ].IrqId;
        const nvic_RequestState_t  nvicState = Nvic_Set_PeriphIrq_Prio( irqId, irqPrio );

        if( NVIC_REQUEST_OK != nvicState )
        {
            retState = OTFDEC_REQUEST_ERROR;
        }
        else
        {
            /* Priority is set */
        }
    }
    else
    {
        /* The engine is not initialized */
    }
#else
    (void)periphId;
    (void)irqPrio;
#endif /* OTFDEC1 */

    return ( retState );
}


/**
 * \brief Gets the priority of the interrupt of an engine.
 *
 * \param periphId [in]:  Engine
 * \param irqPrio  [out]: Pointer to store the interrupt priority. Must not be OTFDEC_NULL_PTR.
 *
 * \return Function processing state. Returns \ref OTFDEC_REQUEST_OK if request
 *         was processed without problems. Otherwise returns \ref OTFDEC_REQUEST_ERROR (the
 *         engine is not initialized, invalid parameter).
 */
otfDec_RequestState_t OtfDec_Get_IrqPriority( otfDec_PeriphId_t periphId,
                                              otfDec_IrqPrio_t * const irqPrio )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(OTFDEC1)
    retState = OtfDec_Check_Initialized( periphId );

    if( ( OTFDEC_REQUEST_OK == retState ) &&
        ( OTFDEC_NULL_PTR   != irqPrio  )    )
    {
        const nvic_PeriphIrqList_t irqId     = otfDec_PeriphInfoLut[ periphId ].IrqId;
        const nvic_RequestState_t  nvicState = Nvic_Get_PeriphIrq_Prio( irqId, irqPrio );

        if( NVIC_REQUEST_OK != nvicState )
        {
            retState = OTFDEC_REQUEST_ERROR;
        }
        else
        {
            /* Priority is read */
        }
    }
    else
    {
        /* Invalid parameter or the engine is not initialized */
        retState = OTFDEC_REQUEST_ERROR;
    }
#else
    (void)periphId;
    (void)irqPrio;
#endif /* OTFDEC1 */

    return ( retState );
}

#if defined(OTFDEC1)
/* ========================= LOCAL FUNCTIONS ================================ */

/**
 * \brief Checks that the engine exists and is initialized.
 *
 * \param periphId [in]: Engine
 *
 * \return \ref OTFDEC_REQUEST_OK for an initialized engine, otherwise \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Check_Initialized( otfDec_PeriphId_t periphId )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

    if( OTFDEC_PERIPH_CNT > periphId )
    {
        if( OTFDEC_FUNCTION_ACTIVE == otfDec_RuntimeData[ periphId ].InitState )
        {
            retState = OTFDEC_REQUEST_OK;
        }
        else
        {
            /* The engine is not initialized */
            retState = OTFDEC_REQUEST_ERROR;
        }
    }
    else
    {
        /* Invalid engine */
        retState = OTFDEC_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Checks that the engine is initialized and its registers are writable.
 *
 * \param periphId [in]: Engine
 *
 * \return \ref OTFDEC_REQUEST_OK for an engine which can be written, otherwise \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Check_Writable( otfDec_PeriphId_t periphId )
{
    otfDec_RequestState_t retState = OtfDec_Check_Initialized( periphId );

    if( OTFDEC_REQUEST_OK == retState )
    {
        if( OTFDEC_FUNCTION_ACTIVE != otfDec_RuntimeData[ periphId ].WriteState )
        {
            /* Nonsecure build with TrustZone enabled: the write would be discarded */
            retState = OTFDEC_REQUEST_ERROR;
        }
        else
        {
            /* Registers are writable */
        }
    }
    else
    {
        /* The engine is not initialized */
    }

    return ( retState );
}


/**
 * \brief Checks that the engine is initialized and the region exists.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 *
 * \return \ref OTFDEC_REQUEST_OK for an existing region of an initialized engine, otherwise
 *         \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Check_Region( otfDec_PeriphId_t periphId,
                                                  otfDec_RegionId_t regionId )
{
    otfDec_RequestState_t retState = OtfDec_Check_Initialized( periphId );

    if( OTFDEC_REQUEST_OK == retState )
    {
        if( OTFDEC_REGION_CNT <= regionId )
        {
            /* Invalid region */
            retState = OTFDEC_REQUEST_ERROR;
        }
        else
        {
            /* Region exists */
        }
    }
    else
    {
        /* The engine is not initialized */
    }

    return ( retState );
}


/**
 * \brief Validates the description of a region: pointer, mode, alignment, order and the window.
 *
 * \param periphId     [in]: Engine
 * \param regionConfig [in]: Pointer to the description of the region
 *
 * \return \ref OTFDEC_REQUEST_OK for a valid description, otherwise \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Check_RegionConfig( otfDec_PeriphId_t periphId,
                                                        const otfDec_RegionConfig_t * const regionConfig )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

    if( OTFDEC_NULL_PTR != regionConfig )
    {
        const otfDec_Address_t windowStart = otfDec_PeriphInfoLut[ periphId ].WindowStart;
        const otfDec_Address_t windowEnd   = ( windowStart + ( OTFDEC_WINDOW_SIZE - 1u ) );
        const otfDec_Address_t startLow    = ( regionConfig->StartAddress & OTFDEC_REGION_GRANULARITY_MASK );
        const otfDec_Address_t endLow      = ( regionConfig->EndAddress   & OTFDEC_REGION_GRANULARITY_MASK );

        if( ( OTFDEC_MODE_CNT                >  regionConfig->Mode         ) &&
            ( 0u                             == startLow                   ) &&
            ( OTFDEC_REGION_GRANULARITY_MASK == endLow                     ) &&
            ( regionConfig->EndAddress       >  regionConfig->StartAddress ) &&
            ( windowStart                    <= regionConfig->StartAddress ) &&
            ( windowEnd                      >= regionConfig->EndAddress   )    )
        {
            retState = OTFDEC_REQUEST_OK;
        }
        else
        {
            /* Mode out of the list, range not aligned, not ordered or out of the window */
            retState = OTFDEC_REQUEST_ERROR;
        }
    }
    else
    {
        /* No description */
        retState = OTFDEC_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Checks that a range does not overlap an active region of the engine (the region itself is skipped).
 *
 * The hardware keeps the address bits 27:0, the ranges are compared in this width.
 *
 * \param periphId     [in]: Engine
 * \param regionId     [in]: Region which gets the range
 * \param startAddress [in]: First address of the range
 * \param endAddress   [in]: Last address of the range
 *
 * \return \ref OTFDEC_REQUEST_OK if there is no overlap, otherwise \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Check_Overlap( otfDec_PeriphId_t periphId,
                                                   otfDec_RegionId_t regionId,
                                                   otfDec_Address_t startAddress,
                                                   otfDec_Address_t endAddress )
{
    otfDec_RequestState_t  retState   = OTFDEC_REQUEST_OK;
    const otfDec_Address_t startValue = ( startAddress & OTFDEC_REG_ADDR_MASK );
    const otfDec_Address_t endValue   = ( endAddress   & OTFDEC_REG_ADDR_MASK );

    for( uint32_t regionIdx = 0u; OTFDEC_REGION_CNT > regionIdx; regionIdx++ )
    {
        const otfDec_RegionId_t      otherId     = (otfDec_RegionId_t)regionIdx;
        const otfDec_FunctionState_t otherState  = OtfDec_Reg_Get_RegionEnable( periphId, otherId );
        const otfDec_Address_t       otherStart  = OtfDec_Reg_Get_RegionStart( periphId, otherId );
        const otfDec_Address_t       otherEnd    = OtfDec_Reg_Get_RegionEnd( periphId, otherId );

        if( ( regionId               == otherId    ) ||
            ( OTFDEC_FUNCTION_ACTIVE != otherState )    )
        {
            /* The region itself or a disabled region, nothing to compare */
        }
        else if( ( startValue <= otherEnd   ) &&
                 ( endValue   >= otherStart )    )
        {
            retState = OTFDEC_REQUEST_ERROR;
        }
        else
        {
            /* The ranges do not overlap */
        }
    }

    return ( retState );
}


/**
 * \brief Reads the TrustZone state and the write access, enables the clock and configures the engine.
 *
 * \param otfDecConfig [in]: Pointer to OTFDEC configuration. Must not be OTFDEC_NULL_PTR.
 *
 * \return \ref OTFDEC_REQUEST_OK if the engine is configured as required, otherwise \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Set_Hardware( const otfDec_Config_t * const otfDecConfig )
{
    otfDec_RequestState_t    retState    = OTFDEC_REQUEST_ERROR;
    otfDec_FunctionState_t   writeState  = OTFDEC_FUNCTION_INACTIVE;
    const otfDec_PeriphId_t  periphId    = otfDecConfig->PeriphId;
    const otfDec_RequestState_t accessState = OtfDec_Get_WriteState( &writeState );

    if( OTFDEC_REQUEST_OK == accessState )
    {
        const rcc_RequestState_t rccState = Rcc_Set_PeriphActive( otfDec_PeriphInfoLut[ periphId ].RccId );

        if( RCC_REQUEST_OK == rccState )
        {
            OtfDec_Reset_RuntimeData( periphId );
            otfDec_RuntimeData[ periphId ].InitState  = OTFDEC_FUNCTION_ACTIVE;
            otfDec_RuntimeData[ periphId ].WriteState = writeState;

            retState = OtfDec_Set_Registers( otfDecConfig );

            if( OTFDEC_REQUEST_OK != retState )
            {
                /* Self-verification failed - interrupt is deactivated */
                (void)OtfDec_Deinit( periphId );
            }
            else
            {
                /* Engine is initialized with the required configuration */
            }
        }
        else
        {
            /* Peripheral clock can not be activated */
            retState = OTFDEC_REQUEST_ERROR;
        }
    }
    else
    {
        /* The TrustZone state is not available */
        retState = OTFDEC_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Writes the configuration of the engine: interrupt deactivation, flags, interrupt configuration.
 *
 * Nothing is written when the registers are not writable (nonsecure build with TrustZone enabled).
 *
 * \param otfDecConfig [in]: Pointer to OTFDEC configuration. Must not be OTFDEC_NULL_PTR.
 *
 * \return \ref OTFDEC_REQUEST_OK if all register values were read back, otherwise \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Set_Registers( const otfDec_Config_t * const otfDecConfig )
{
    otfDec_RequestState_t   retState = OTFDEC_REQUEST_ERROR;
    const otfDec_PeriphId_t periphId = otfDecConfig->PeriphId;

    if( OTFDEC_FUNCTION_ACTIVE == otfDec_RuntimeData[ periphId ].WriteState )
    {
        const nvic_RequestState_t nvicState = Nvic_Set_PeriphIrq_Inactive( otfDec_PeriphInfoLut[ periphId ].IrqId );

        if( NVIC_REQUEST_OK == nvicState )
        {
            retState = OtfDec_Reg_Set_IrqMask( periphId, (otfDec_ErrorMask_t)OTFDEC_ERROR_NONE );
        }
        else
        {
            /* Interrupt can not be deactivated */
            retState = OTFDEC_REQUEST_ERROR;
        }

        if( OTFDEC_REQUEST_OK == retState )
        {
            OtfDec_Reg_Clear_Errors( periphId, (otfDec_ErrorMask_t)OTFDEC_ERROR_ALL );

            retState = OtfDec_Set_IsrConfig( otfDecConfig );
        }
        else
        {
            /* Previous step failed */
        }
    }
    else if( OTFDEC_NULL_PTR == otfDecConfig->ErrorIsr )
    {
        /* Registers are not writable, the engine is used without the interrupt */
        retState = OTFDEC_REQUEST_OK;
    }
    else
    {
        /* The interrupt cannot be enabled by a nonsecure write */
        retState = OTFDEC_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Configures and activates the interrupt when the error callback is configured.
 *
 * \param otfDecConfig [in]: Pointer to OTFDEC configuration. Must not be OTFDEC_NULL_PTR.
 *
 * \return \ref OTFDEC_REQUEST_OK if the interrupt is not used or is active, otherwise \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Set_IsrConfig( const otfDec_Config_t * const otfDecConfig )
{
    otfDec_RequestState_t   retState = OTFDEC_REQUEST_ERROR;
    const otfDec_PeriphId_t periphId = otfDecConfig->PeriphId;

    if( OTFDEC_NULL_PTR != otfDecConfig->ErrorIsr )
    {
        const otfDec_PeriphInfo_t * const periphInfo = &otfDec_PeriphInfoLut[ periphId ];
        nvic_RequestState_t               nvicState  = NVIC_REQUEST_ERROR;

        otfDec_RuntimeData[ periphId ].ErrorIsr = otfDecConfig->ErrorIsr;

        nvicState = Nvic_Set_PeriphIrq_Handler( periphInfo->IrqId, periphInfo->IsrHandler );

        if( NVIC_REQUEST_OK == nvicState )
        {
            nvicState = Nvic_Set_PeriphIrq_Prio( periphInfo->IrqId, otfDecConfig->IrqPriority );
        }
        else
        {
            /* Handler configuration failed */
        }

        if( NVIC_REQUEST_OK == nvicState )
        {
            retState = OtfDec_Reg_Set_IrqMask( periphId, (otfDec_ErrorMask_t)OTFDEC_ERROR_ALL );
        }
        else
        {
            /* Previous step failed */
            retState = OTFDEC_REQUEST_ERROR;
        }

        if( OTFDEC_REQUEST_OK == retState )
        {
            nvicState = Nvic_Set_PeriphIrq_Active( periphInfo->IrqId );

            if( NVIC_REQUEST_OK != nvicState )
            {
                retState = OTFDEC_REQUEST_ERROR;
            }
            else
            {
                /* Interrupt is active */
            }
        }
        else
        {
            /* Previous step failed */
        }
    }
    else
    {
        /* No callback, the interrupt is not used */
        retState = OTFDEC_REQUEST_OK;
    }

    return ( retState );
}


/**
 * \brief Finds out whether the registers of the engine are writable.
 *
 * A build for the secure state writes the registers. A nonsecure build asks the Flash module for the
 * TrustZone state: the registers are writable as long as the TrustZone is disabled.
 *
 * \param writeState [out]: Pointer to store the write access. Must not be OTFDEC_NULL_PTR.
 *
 * \return \ref OTFDEC_REQUEST_OK if the state is known, otherwise \ref OTFDEC_REQUEST_ERROR (the Flash
 *         module does not know the TrustZone state).
 */
static otfDec_RequestState_t OtfDec_Get_WriteState( otfDec_FunctionState_t * const writeState )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

#if defined(__ARM_FEATURE_CMSE) && \
    ( 3 == __ARM_FEATURE_CMSE )
    *writeState = OTFDEC_FUNCTION_ACTIVE;
    retState    = OTFDEC_REQUEST_OK;
#else
    flash_TrustZoneState_t     tzState;
    const flash_RequestState_t flashState = Flash_Get_TrustZoneState( &tzState );

    if( FLASH_REQUEST_OK == flashState )
    {
        if( FLASH_FUNCTION_ACTIVE == tzState.TzState )
        {
            *writeState = OTFDEC_FUNCTION_INACTIVE;
        }
        else
        {
            *writeState = OTFDEC_FUNCTION_ACTIVE;
        }

        retState = OTFDEC_REQUEST_OK;
    }
    else
    {
        /* The TrustZone state is not available (Flash module not initialized) */
        retState = OTFDEC_REQUEST_ERROR;
    }
#endif

    return ( retState );
}


/**
 * \brief Sets the runtime data of an engine to the state after the reset.
 *
 * \param periphId [in]: Engine
 */
static void OtfDec_Reset_RuntimeData( otfDec_PeriphId_t periphId )
{
    otfDec_RuntimeData[ periphId ].InitState  = OTFDEC_FUNCTION_INACTIVE;
    otfDec_RuntimeData[ periphId ].WriteState = OTFDEC_FUNCTION_INACTIVE;
    otfDec_RuntimeData[ periphId ].ErrorIsr   = OTFDEC_NULL_PTR;
}


/**
 * \brief Writes a validated description of a region: mode, key (with the CRC check), range, nonce.
 *
 * \param periphId     [in]: Engine
 * \param regionId     [in]: Region of the engine
 * \param regionConfig [in]: Pointer to the validated description. Must not be OTFDEC_NULL_PTR.
 *
 * \return \ref OTFDEC_REQUEST_OK if everything was written and read back (the key CRC matches),
 *         otherwise \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Write_Region( otfDec_PeriphId_t periphId,
                                                  otfDec_RegionId_t regionId,
                                                  const otfDec_RegionConfig_t * const regionConfig )
{
    otfDec_RequestState_t retState = OtfDec_Reg_Set_RegionMode( periphId,
                                                                regionId,
                                                                regionConfig->Mode,
                                                                regionConfig->Version );

    if( OTFDEC_REQUEST_OK == retState )
    {
        retState = OtfDec_Write_Key( periphId, regionId, regionConfig->Key );
    }
    else
    {
        /* Previous step failed */
    }

    if( OTFDEC_REQUEST_OK == retState )
    {
        retState = OtfDec_Reg_Set_RegionRange( periphId,
                                               regionId,
                                               regionConfig->StartAddress,
                                               regionConfig->EndAddress );
    }
    else
    {
        /* Previous step failed */
    }

    if( OTFDEC_REQUEST_OK == retState )
    {
        retState = OtfDec_Reg_Set_RegionNonce( periphId,
                                               regionId,
                                               OtfDec_Pack_Word( &regionConfig->Nonce[ 0u ] ),
                                               OtfDec_Pack_Word( &regionConfig->Nonce[ OTFDEC_WORD_SIZE ] ) );
    }
    else
    {
        /* Previous step failed */
    }

    return ( retState );
}


/**
 * \brief Writes the key and compares the CRC of the hardware with the CRC computed from the key.
 *
 * The words of the key are held on the stack only and cleared before the function returns.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 * \param key      [in]: The 16 bytes of the key (see \ref otfDec_RegionConfig_t). Must not be OTFDEC_NULL_PTR.
 *
 * \return \ref OTFDEC_REQUEST_OK if the CRC of the hardware equals the computed CRC, otherwise
 *         \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Write_Key( otfDec_PeriphId_t periphId,
                                               otfDec_RegionId_t regionId,
                                               const uint8_t * const key )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;
    otfDec_Word_t         keyWords[ OTFDEC_REG_KEY_WORD_CNT ];

    /* KEYR0 holds the least significant bytes of the key, KEYR3 the most significant bytes */
    for( uint32_t wordIdx = 0u; OTFDEC_REG_KEY_WORD_CNT > wordIdx; wordIdx++ )
    {
        const uint32_t byteIdx = ( OTFDEC_KEY_SIZE - ( OTFDEC_WORD_SIZE * ( wordIdx + 1u ) ) );

        keyWords[ wordIdx ] = OtfDec_Pack_Word( &key[ byteIdx ] );
    }

    OtfDec_Reg_Write_Key( periphId, regionId, keyWords );

    {
        const otfDec_Crc_t hardwareCrc = OtfDec_Reg_Get_KeyCrc( periphId, regionId );
        const otfDec_Crc_t computedCrc = OtfDec_Calc_KeyCrc( keyWords );

        if( hardwareCrc == computedCrc )
        {
            retState = OTFDEC_REQUEST_OK;
        }
        else
        {
            /* A wrong key was loaded */
            retState = OTFDEC_REQUEST_ERROR;
        }
    }

    for( uint32_t wordIdx = 0u; OTFDEC_REG_KEY_WORD_CNT > wordIdx; wordIdx++ )
    {
        keyWords[ wordIdx ] = 0u;
    }

    return ( retState );
}


/**
 * \brief Packs four bytes (the most significant byte first) to a word.
 *
 * \param bytes [in]: The first of four bytes. Must not be OTFDEC_NULL_PTR.
 *
 * \return The word.
 */
static otfDec_Word_t OtfDec_Pack_Word( const uint8_t * const bytes )
{
    otfDec_Word_t retWord = 0u;

    for( uint32_t byteIdx = 0u; OTFDEC_WORD_SIZE > byteIdx; byteIdx++ )
    {
        retWord = ( ( retWord << OTFDEC_BITS_PER_BYTE ) | bytes[ byteIdx ] );
    }

    return ( retWord );
}


/**
 * \brief Calculates the key CRC the same way as the hardware (algorithm of the reference manual).
 *
 * \param keyWords [in]: The words written to KEYR0 - KEYR3 (KEYR0 first). Must not be OTFDEC_NULL_PTR.
 *
 * \return The 8-bit CRC.
 */
static otfDec_Crc_t OtfDec_Calc_KeyCrc( const otfDec_Word_t * const keyWords )
{
    otfDec_Word_t crc = 0u;

    for( uint32_t wordIdx = 0u; OTFDEC_REG_KEY_WORD_CNT > wordIdx; wordIdx++ )
    {
        const otfDec_Word_t strobe  = otfDec_CrcStrobeLut[ wordIdx ];
        otfDec_Word_t       keyWord = keyWords[ wordIdx ];

        if( 0u == wordIdx )
        {
            keyWord ^= strobe;
        }
        else
        {
            keyWord ^= ( ( strobe << OTFDEC_CRC_STROBE_HIGH_SHIFT ) | ( crc << OTFDEC_CRC_HIGH_SHIFT ) |
                         ( strobe << OTFDEC_CRC_STROBE_LOW_SHIFT  ) | crc );
        }

        crc = 0u;

        for( uint32_t bitIdx = 0u; OTFDEC_WORD_BITS > bitIdx; bitIdx++ )
        {
            const otfDec_Word_t keyBit   = ( keyWord >> ( OTFDEC_WORD_BITS - 1u - bitIdx ) );
            const otfDec_Word_t feedback = ( ( ( crc >> OTFDEC_CRC_MSB_SHIFT ) ^ keyBit ) & 1u );

            crc = ( ( crc << 1u ) & OTFDEC_CRC_MASK );

            if( 0u != feedback )
            {
                crc ^= OTFDEC_CRC_POLY;
            }
            else
            {
                /* No feedback */
            }
        }

        crc ^= OTFDEC_CRC_FINAL_XOR;
    }

    return ( (otfDec_Crc_t)crc );
}


/**
 * \brief Handles the interrupt of an engine: reads and clears the error flags, calls the callback.
 *
 * \param periphId [in]: Engine
 */
static void OtfDec_Process_Irq( otfDec_PeriphId_t periphId )
{
    const otfDec_ErrorMask_t errors = OtfDec_Reg_Get_Errors( periphId );

    OtfDec_Reg_Clear_Errors( periphId, errors );

    if( ( 0u              != errors                                  ) &&
        ( OTFDEC_NULL_PTR != otfDec_RuntimeData[ periphId ].ErrorIsr )    )
    {
        otfDec_RuntimeData[ periphId ].ErrorIsr( periphId, (otfDec_Error_t)errors );
    }
    else
    {
        /* No error or no callback */
    }
}

/* =========================== INTERRUPT HANDLERS =========================== */

/**
 * \brief OTFDEC1 interrupt handler.
 */
static void OtfDec_IsrHandler1( void )
{
    OtfDec_Process_Irq( OTFDEC_PERIPH_1 );

    __DSB();
}

#if defined(OTFDEC2)
/**
 * \brief OTFDEC2 interrupt handler.
 */
static void OtfDec_IsrHandler2( void )
{
    OtfDec_Process_Irq( OTFDEC_PERIPH_2 );

    __DSB();
}
#endif /* OTFDEC2 */
#endif /* OTFDEC1 */
