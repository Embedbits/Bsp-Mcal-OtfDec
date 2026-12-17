/**
 * \author Mr.Nobody
 * \file OtfDec_Reg.c
 * \ingroup OtfDec
 * \brief OtfDec module Reg component functionality.
 *
 * Register access of the module: generic accessors (bounds checked engine, region and register
 * ID) and the register protocols of the on-the-fly decryption engine. The registers are written
 * only here, the masks come from the CMSIS device header.
 *
 * Properties of the registers, which the protocols respect (RM0481, RM0517 - OTFDEC chapter):
 * - The mode of a region is written before its key: a change of the mode clears the key and the
 *   key CRC.
 * - The key registers are write only and have to be written in the order KEYR0, KEYR1, KEYR2, KEYR3
 *   (each once), the hardware computes the key CRC (KEYCRC of the configuration register) from this
 *   sequence. The CRC is read as zero until the sequence is complete.
 * - The writes to the configuration, the range and the nonce registers are ignored as long as CONFIGLOCK
 *   is set, the writes to the key registers as long as CONFIGLOCK or KEYLOCK is set. Both lock bits are
 *   set once and cleared by the reset of the engine only. CONFIGLOCK sets KEYLOCK.
 * - The address registers keep the bits 27:12 only: the read value has the four most significant
 *   bits zero, the start address has the 12 least significant bits zero, the end address has them one.
 * - The flags of OTFDEC_ISR are set by the hardware and cleared by writing 1 to the bit of OTFDEC_ICR.
 * - The registers accept 32-bit word accesses only.
 *
 */
/* ============================== INCLUDES ================================== */
#include "OtfDec_Reg.h"                     /* Self include                   */
#include "OtfDec_Types.h"                   /* Module types definitions       */
#include "Stm32.h"                          /* OTFDEC registers definition    */
#include "stddef.h"                         /* offsetof                       */

#if defined(OTFDEC1)
/* ============================== TYPEDEFS ================================== */

/* ======================== FORWARD DECLARATIONS ============================ */

static volatile uint32_t *      OtfDec_Get_RegAddr              ( otfDec_PeriphId_t periphId,
                                                                  otfDec_RegId_t regId );
static volatile uint32_t *      OtfDec_Get_RegionRegAddr        ( otfDec_PeriphId_t periphId,
                                                                  otfDec_RegionId_t regionId,
                                                                  otfDec_RegionRegId_t regId );

static otfDec_RequestState_t    OtfDec_Reg_Wait_RegVal          ( otfDec_PeriphId_t periphId,
                                                                  otfDec_RegId_t regId,
                                                                  uint32_t regMask,
                                                                  uint32_t regValue );
static otfDec_RequestState_t    OtfDec_Reg_Wait_RegionRegVal    ( otfDec_PeriphId_t periphId,
                                                                  otfDec_RegionId_t regionId,
                                                                  otfDec_RegionRegId_t regId,
                                                                  uint32_t regMask,
                                                                  uint32_t regValue );

/* ========================== SYMBOLIC CONSTANTS ============================ */

/** \brief Count of read-back iterations of a written register value */
#define OTFDEC_REG_READBACK_TIMEOUT_RAW     ( 0x1000u )

/** \brief Interrupt enable bits of OTFDEC_IER (the same bits as the flags of OTFDEC_ISR) */
#define OTFDEC_REG_IER_MASK                 ( OTFDEC_IER_SEIE | OTFDEC_IER_XONEIE | OTFDEC_IER_KEIE )

/** \brief Flag bits of OTFDEC_ISR */
#define OTFDEC_REG_ISR_MASK                 ( OTFDEC_ISR_SEIF | OTFDEC_ISR_XONEIF | OTFDEC_ISR_KEIF )

/** \brief Clear bits of OTFDEC_ICR */
#define OTFDEC_REG_ICR_MASK                 ( OTFDEC_ICR_SEIF | OTFDEC_ICR_XONEIF | OTFDEC_ICR_KEIF )

/** \brief Both lock bits of a region (the lock of the configuration sets the lock of the key) */
#define OTFDEC_REG_CFGR_LOCK_MASK           ( OTFDEC_REG_CONFIGR_CONFIGLOCK | OTFDEC_REG_CONFIGR_KEYLOCK )

/** \brief Fields of the region configuration register written by the mode protocol */
#define OTFDEC_REG_CFGR_MODE_MASK           ( OTFDEC_REG_CONFIGR_MODE | OTFDEC_REG_CONFIGR_VERSION )

/** \brief Value of the MODE field: all reads are decrypted (selection 10) */
#define OTFDEC_REG_MODE_DEFAULT             ( OTFDEC_REG_CONFIGR_MODE_1 )

/** \brief Value of the MODE field: enhanced encryption, execute only (selection 11) */
#define OTFDEC_REG_MODE_ENHANCED            ( OTFDEC_REG_CONFIGR_MODE_1 | OTFDEC_REG_CONFIGR_MODE_0 )

/** \brief Offset of the first region from the base address of the engine */
#define OTFDEC_REG_REGION_OFFSET            ( 0x20u )

/** \brief Distance of the regions of an engine */
#define OTFDEC_REG_REGION_STRIDE            ( 0x30u )

/* =============================== MACROS =================================== */

/** \brief Index of a register of the CMSIS structure in 32-bit words */
#define OTFDEC_REG_WORD_INDEX( TYPE, MEMBER )   ( offsetof( TYPE, MEMBER ) / sizeof( uint32_t ) )

/* ========================== EXPORTED VARIABLES ============================ */

/* =========================== LOCAL VARIABLES ============================== */

/** \brief Base addresses of the engines, indexed by \ref otfDec_PeriphId_t */
static OTFDEC_TypeDef * const otfDec_PeriphLut[] =
{
#if defined(OTFDEC1)
    OTFDEC1,
#endif
#if defined(OTFDEC2)
    OTFDEC2,
#endif
};

_Static_assert( OTFDEC_PERIPH_CNT == ( sizeof( otfDec_PeriphLut ) / sizeof( otfDec_PeriphLut[ 0u ] ) ),
                "OtfDec_Reg: otfDec_PeriphLut has incorrect size." );


/* The regions follow the registers of the engine (the device header has the region addresses of OTFDEC1 only) */
_Static_assert( ( OTFDEC1_BASE + OTFDEC_REG_REGION_OFFSET ) == OTFDEC1_REGION1_BASE,
                "OtfDec_Reg: the offset of the first region does not match the device header." );

_Static_assert( ( OTFDEC1_BASE + OTFDEC_REG_REGION_OFFSET +
                  ( OTFDEC_REG_REGION_STRIDE * ( (uint32_t)OTFDEC_REGION_CNT - 1u ) ) ) == OTFDEC1_REGION4_BASE,
                "OtfDec_Reg: the stride of the regions does not match the device header." );


/** \brief Word index of the registers of an engine in the CMSIS structure, indexed by \ref otfDec_RegId_t */
static const uint32_t otfDec_RegIndexLut[] =
{
    OTFDEC_REG_WORD_INDEX( OTFDEC_TypeDef, CR       ), /**< \ref OTFDEC_REG_CR       */
    OTFDEC_REG_WORD_INDEX( OTFDEC_TypeDef, PRIVCFGR ), /**< \ref OTFDEC_REG_PRIVCFGR */
    OTFDEC_REG_WORD_INDEX( OTFDEC_TypeDef, ISR      ), /**< \ref OTFDEC_REG_ISR      */
    OTFDEC_REG_WORD_INDEX( OTFDEC_TypeDef, ICR      ), /**< \ref OTFDEC_REG_ICR      */
    OTFDEC_REG_WORD_INDEX( OTFDEC_TypeDef, IER      ), /**< \ref OTFDEC_REG_IER      */
};

_Static_assert( OTFDEC_REG_CNT == ( sizeof( otfDec_RegIndexLut ) / sizeof( otfDec_RegIndexLut[ 0u ] ) ),
                "OtfDec_Reg: otfDec_RegIndexLut has incorrect size." );


/** \brief Word index of the registers of a region in the CMSIS structure, indexed by \ref otfDec_RegionRegId_t */
static const uint32_t otfDec_RegionRegIndexLut[] =
{
    OTFDEC_REG_WORD_INDEX( OTFDEC_Region_TypeDef, REG_CONFIGR    ), /**< \ref OTFDEC_REGION_REG_CFGR    */
    OTFDEC_REG_WORD_INDEX( OTFDEC_Region_TypeDef, REG_START_ADDR ), /**< \ref OTFDEC_REGION_REG_START   */
    OTFDEC_REG_WORD_INDEX( OTFDEC_Region_TypeDef, REG_END_ADDR   ), /**< \ref OTFDEC_REGION_REG_END     */
    OTFDEC_REG_WORD_INDEX( OTFDEC_Region_TypeDef, REG_NONCER0    ), /**< \ref OTFDEC_REGION_REG_NONCER0 */
    OTFDEC_REG_WORD_INDEX( OTFDEC_Region_TypeDef, REG_NONCER1    ), /**< \ref OTFDEC_REGION_REG_NONCER1 */
    OTFDEC_REG_WORD_INDEX( OTFDEC_Region_TypeDef, REG_KEYR0      ), /**< \ref OTFDEC_REGION_REG_KEYR0   */
    OTFDEC_REG_WORD_INDEX( OTFDEC_Region_TypeDef, REG_KEYR1      ), /**< \ref OTFDEC_REGION_REG_KEYR1   */
    OTFDEC_REG_WORD_INDEX( OTFDEC_Region_TypeDef, REG_KEYR2      ), /**< \ref OTFDEC_REGION_REG_KEYR2   */
    OTFDEC_REG_WORD_INDEX( OTFDEC_Region_TypeDef, REG_KEYR3      ), /**< \ref OTFDEC_REGION_REG_KEYR3   */
};

_Static_assert( OTFDEC_REGION_REG_CNT ==
                ( sizeof( otfDec_RegionRegIndexLut ) / sizeof( otfDec_RegionRegIndexLut[ 0u ] ) ),
                "OtfDec_Reg: otfDec_RegionRegIndexLut has incorrect size." );


/** \brief Values of the MODE field, indexed by \ref otfDec_Mode_t */
static const uint32_t otfDec_ModeLut[] =
{
    OTFDEC_REG_MODE_DEFAULT,                    /**< \ref OTFDEC_MODE_DEFAULT  - selection 10 */
    OTFDEC_REG_MODE_ENHANCED,                   /**< \ref OTFDEC_MODE_ENHANCED - selection 11 */
};

_Static_assert( OTFDEC_MODE_CNT == ( sizeof( otfDec_ModeLut ) / sizeof( otfDec_ModeLut[ 0u ] ) ),
                "OtfDec_Reg: otfDec_ModeLut has incorrect size." );


/* The errors of the module are the flag bits of the hardware (the same bit in the status, clear and enable register) */
_Static_assert( OTFDEC_ERROR_SECURITY == OTFDEC_ISR_SEIF,
                "OtfDec_Reg: OTFDEC_ERROR_SECURITY does not match SEIF." );

_Static_assert( OTFDEC_ERROR_EXECUTE_ONLY == OTFDEC_ISR_XONEIF,
                "OtfDec_Reg: OTFDEC_ERROR_EXECUTE_ONLY does not match XONEIF." );

_Static_assert( OTFDEC_ERROR_KEY == OTFDEC_ISR_KEIF,
                "OtfDec_Reg: OTFDEC_ERROR_KEY does not match KEIF." );

_Static_assert( OTFDEC_REG_ISR_MASK == OTFDEC_REG_IER_MASK,
                "OtfDec_Reg: the flag and enable bits do not match." );

_Static_assert( OTFDEC_REG_ISR_MASK == OTFDEC_REG_ICR_MASK,
                "OtfDec_Reg: the flag and clear bits do not match." );

_Static_assert( OTFDEC_ERROR_ALL == OTFDEC_REG_ISR_MASK,
                "OtfDec_Reg: OTFDEC_ERROR_ALL does not match the flags." );

/* ========================= EXPORTED FUNCTIONS ============================= */

/**
 * \brief Updates the register of an engine with given mask and value.
 *
 * \param periphId [in]: Engine
 * \param regId    [in]: OTFDEC register ID
 * \param regMask  [in]: Mask to apply to the register
 * \param regValue [in]: Value to set in the register
 */
void OtfDec_Set_RegVal( otfDec_PeriphId_t periphId,
                        otfDec_RegId_t regId,
                        uint32_t regMask,
                        uint32_t regValue )
{
    volatile uint32_t * const regAddr = OtfDec_Get_RegAddr( periphId, regId );

    if( OTFDEC_NULL_PTR != regAddr )
    {
        *regAddr = ( ( *regAddr & ~regMask ) | ( regValue & regMask ) );
    }
    else
    {
        /* Invalid engine or register ID, no action required */
    }
}


/**
 * \brief Gets the register value of an engine with given mask.
 *
 * \param periphId [in]: Engine
 * \param regId    [in]: OTFDEC register ID
 * \param regMask  [in]: Mask to apply to the register
 *
 * \return Register value with applied mask, 0 for an invalid engine or register ID
 */
uint32_t OtfDec_Get_RegVal( otfDec_PeriphId_t periphId,
                            otfDec_RegId_t regId,
                            uint32_t regMask )
{
    uint32_t                          retValue = 0u;
    const volatile uint32_t * const   regAddr  = OtfDec_Get_RegAddr( periphId, regId );

    if( OTFDEC_NULL_PTR != regAddr )
    {
        retValue = ( *regAddr & regMask );
    }
    else
    {
        /* Invalid engine or register ID, zero is returned */
        retValue = 0u;
    }

    return ( retValue );
}


/**
 * \brief Writes the whole register of an engine (no read-modify-write).
 *
 * Used for the registers with the write-1-to-clear bits (OTFDEC_ICR), where the read
 * value must not be written back.
 *
 * \param periphId [in]: Engine
 * \param regId    [in]: OTFDEC register ID
 * \param regValue [in]: Value to write to the register
 */
void OtfDec_Write_RegVal( otfDec_PeriphId_t periphId,
                          otfDec_RegId_t regId,
                          uint32_t regValue )
{
    volatile uint32_t * const regAddr = OtfDec_Get_RegAddr( periphId, regId );

    if( OTFDEC_NULL_PTR != regAddr )
    {
        *regAddr = regValue;
    }
    else
    {
        /* Invalid engine or register ID, no action required */
    }
}


/**
 * \brief Updates the register of a region with given mask and value.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 * \param regId    [in]: Region register ID
 * \param regMask  [in]: Mask to apply to the register
 * \param regValue [in]: Value to set in the register
 */
void OtfDec_Set_RegionRegVal( otfDec_PeriphId_t periphId,
                              otfDec_RegionId_t regionId,
                              otfDec_RegionRegId_t regId,
                              uint32_t regMask,
                              uint32_t regValue )
{
    volatile uint32_t * const regAddr = OtfDec_Get_RegionRegAddr( periphId, regionId, regId );

    if( OTFDEC_NULL_PTR != regAddr )
    {
        *regAddr = ( ( *regAddr & ~regMask ) | ( regValue & regMask ) );
    }
    else
    {
        /* Invalid engine, region or register ID, no action required */
    }
}


/**
 * \brief Gets the register value of a region with given mask.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 * \param regId    [in]: Region register ID
 * \param regMask  [in]: Mask to apply to the register
 *
 * \return Register value with applied mask, 0 for an invalid engine, region or register ID
 */
uint32_t OtfDec_Get_RegionRegVal( otfDec_PeriphId_t periphId,
                                  otfDec_RegionId_t regionId,
                                  otfDec_RegionRegId_t regId,
                                  uint32_t regMask )
{
    uint32_t                        retValue = 0u;
    const volatile uint32_t * const regAddr  = OtfDec_Get_RegionRegAddr( periphId, regionId, regId );

    if( OTFDEC_NULL_PTR != regAddr )
    {
        retValue = ( *regAddr & regMask );
    }
    else
    {
        /* Invalid engine, region or register ID, zero is returned */
        retValue = 0u;
    }

    return ( retValue );
}


/**
 * \brief Writes the whole register of a region (no read-modify-write).
 *
 * Used for the write-only key registers, whose read value (zero) must not be written back.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 * \param regId    [in]: Region register ID
 * \param regValue [in]: Value to write to the register
 */
void OtfDec_Write_RegionRegVal( otfDec_PeriphId_t periphId,
                                otfDec_RegionId_t regionId,
                                otfDec_RegionRegId_t regId,
                                uint32_t regValue )
{
    volatile uint32_t * const regAddr = OtfDec_Get_RegionRegAddr( periphId, regionId, regId );

    if( OTFDEC_NULL_PTR != regAddr )
    {
        *regAddr = regValue;
    }
    else
    {
        /* Invalid engine, region or register ID, no action required */
    }
}


/**
 * \brief Converts the masked bits of a flag to the flag state.
 *
 * \param flagBits [in]: Bits of the flag already masked, e.g. the result of \ref OtfDec_Get_RegVal
 *
 * \return \ref OTFDEC_FLAG_ACTIVE if at least one bit is set, otherwise \ref OTFDEC_FLAG_INACTIVE.
 */
otfDec_FlagState_t OtfDec_Get_FlagState( uint32_t flagBits )
{
    otfDec_FlagState_t retState = OTFDEC_FLAG_INACTIVE;

    if( 0u != flagBits )
    {
        retState = OTFDEC_FLAG_ACTIVE;
    }
    else
    {
        retState = OTFDEC_FLAG_INACTIVE;
    }

    return ( retState );
}


/**
 * \brief Writes the interrupt enable bits of an engine and verifies them by read-back.
 *
 * \param periphId [in]: Engine
 * \param irqMask  [in]: Errors (bit mask of \ref otfDec_Error_t) whose interrupt is enabled, the others are disabled
 *
 * \return Returns \ref OTFDEC_REQUEST_OK if the value read back within the timeout. Returns
 *         \ref OTFDEC_REQUEST_ERROR for an invalid engine, a bit out of the errors or when the read-back
 *         does not match.
 */
otfDec_RequestState_t OtfDec_Reg_Set_IrqMask( otfDec_PeriphId_t periphId,
                                              otfDec_ErrorMask_t irqMask )
{
    otfDec_RequestState_t    retState    = OTFDEC_REQUEST_ERROR;
    const otfDec_ErrorMask_t unknownBits = ( irqMask & ~(otfDec_ErrorMask_t)OTFDEC_ERROR_ALL );

    if( ( OTFDEC_PERIPH_CNT >  periphId    ) &&
        ( 0u                == unknownBits )    )
    {
        OtfDec_Set_RegVal( periphId, OTFDEC_REG_IER, OTFDEC_REG_IER_MASK, irqMask );

        retState = OtfDec_Reg_Wait_RegVal( periphId, OTFDEC_REG_IER, OTFDEC_REG_IER_MASK, irqMask );
    }
    else
    {
        /* Invalid engine or an interrupt source out of the list, nothing is written */
        retState = OTFDEC_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Reads the error flags of an engine.
 *
 * \param periphId [in]: Engine
 *
 * \return Pending errors (bit mask of \ref otfDec_Error_t), zero for an invalid engine.
 */
otfDec_ErrorMask_t OtfDec_Reg_Get_Errors( otfDec_PeriphId_t periphId )
{
    return ( OtfDec_Get_RegVal( periphId, OTFDEC_REG_ISR, OTFDEC_REG_ISR_MASK ) );
}


/**
 * \brief Clears the error flags of an engine (write 1 to the clear bits).
 *
 * \param periphId [in]: Engine
 * \param errors   [in]: Errors to clear (bit mask of \ref otfDec_Error_t)
 */
void OtfDec_Reg_Clear_Errors( otfDec_PeriphId_t periphId,
                              otfDec_ErrorMask_t errors )
{
    OtfDec_Write_RegVal( periphId, OTFDEC_REG_ICR, ( errors & OTFDEC_REG_ICR_MASK ) );
}


/**
 * \brief Writes the mode and the firmware version of a region and verifies them by read-back.
 *
 * A change of the mode clears the key and the key CRC of the region, the mode is therefore written
 * before the key.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 * \param mode     [in]: Operating mode
 * \param version  [in]: Firmware version
 *
 * \return Returns \ref OTFDEC_REQUEST_OK if the values read back within the timeout. Returns
 *         \ref OTFDEC_REQUEST_ERROR for a value out of its list (nothing is written) or when the
 *         read-back does not match (e.g. a locked region).
 */
otfDec_RequestState_t OtfDec_Reg_Set_RegionMode( otfDec_PeriphId_t periphId,
                                                 otfDec_RegionId_t regionId,
                                                 otfDec_Mode_t mode,
                                                 otfDec_Version_t version )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

    if( ( OTFDEC_PERIPH_CNT > periphId ) &&
        ( OTFDEC_REGION_CNT > regionId ) &&
        ( OTFDEC_MODE_CNT   > mode     )    )
    {
        const uint32_t cfgValue = ( otfDec_ModeLut[ mode ] |
                                    ( (uint32_t)version << OTFDEC_REG_CONFIGR_VERSION_Pos ) );

        OtfDec_Set_RegionRegVal( periphId, regionId, OTFDEC_REGION_REG_CFGR, OTFDEC_REG_CFGR_MODE_MASK, cfgValue );

        retState = OtfDec_Reg_Wait_RegionRegVal( periphId,
                                                 regionId,
                                                 OTFDEC_REGION_REG_CFGR,
                                                 OTFDEC_REG_CFGR_MODE_MASK,
                                                 cfgValue );
    }
    else
    {
        /* Value is out of its list, nothing is written */
        retState = OTFDEC_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Writes the key of a region (write-only registers) in the order KEYR0 - KEYR3.
 *
 * The key cannot be read back, the result is verified by the key CRC (\ref OtfDec_Reg_Get_KeyCrc).
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 * \param keyWords [in]: Words of the key, keyWords[ 0 ] is written to KEYR0 (KEY[31:0]). Must not be OTFDEC_NULL_PTR.
 */
void OtfDec_Reg_Write_Key( otfDec_PeriphId_t periphId,
                           otfDec_RegionId_t regionId,
                           const otfDec_Word_t * const keyWords )
{
    if( OTFDEC_NULL_PTR != keyWords )
    {
        for( uint32_t wordIdx = 0u; OTFDEC_REG_KEY_WORD_CNT > wordIdx; wordIdx++ )
        {
            OtfDec_Write_RegionRegVal( periphId,
                                       regionId,
                                       (otfDec_RegionRegId_t)( (uint32_t)OTFDEC_REGION_REG_KEYR0 + wordIdx ),
                                       keyWords[ wordIdx ] );
        }
    }
    else
    {
        /* No key, nothing is written */
    }
}


/**
 * \brief Reads the key CRC computed by the hardware when the key was written.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 *
 * \return Key CRC, zero as long as no complete key sequence was written (and for an invalid engine or region).
 */
otfDec_Crc_t OtfDec_Reg_Get_KeyCrc( otfDec_PeriphId_t periphId,
                                    otfDec_RegionId_t regionId )
{
    const uint32_t crcValue = OtfDec_Get_RegionRegVal( periphId,
                                                       regionId,
                                                       OTFDEC_REGION_REG_CFGR,
                                                       OTFDEC_REG_CONFIGR_KEYCRC );

    return ( (otfDec_Crc_t)( crcValue >> OTFDEC_REG_CONFIGR_KEYCRC_Pos ) );
}


/**
 * \brief Writes the start and the end address of a region and verifies them by read-back.
 *
 * \param periphId     [in]: Engine
 * \param regionId     [in]: Region of the engine
 * \param startAddress [in]: First address of the region
 * \param endAddress   [in]: Last address of the region
 *
 * \return Returns \ref OTFDEC_REQUEST_OK if the values read back within the timeout. Returns
 *         \ref OTFDEC_REQUEST_ERROR for an invalid engine or region, or when the read-back does not
 *         match (e.g. a locked region).
 */
otfDec_RequestState_t OtfDec_Reg_Set_RegionRange( otfDec_PeriphId_t periphId,
                                                  otfDec_RegionId_t regionId,
                                                  otfDec_Address_t startAddress,
                                                  otfDec_Address_t endAddress )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

    if( ( OTFDEC_PERIPH_CNT > periphId ) &&
        ( OTFDEC_REGION_CNT > regionId )    )
    {
        const uint32_t startValue = ( startAddress & OTFDEC_REG_ADDR_MASK );
        const uint32_t endValue   = ( endAddress   & OTFDEC_REG_ADDR_MASK );

        OtfDec_Write_RegionRegVal( periphId, regionId, OTFDEC_REGION_REG_START, startValue );
        OtfDec_Write_RegionRegVal( periphId, regionId, OTFDEC_REGION_REG_END  , endValue   );

        retState = OtfDec_Reg_Wait_RegionRegVal( periphId,
                                                 regionId,
                                                 OTFDEC_REGION_REG_START,
                                                 OTFDEC_REG_ADDR_MASK,
                                                 startValue );

        if( OTFDEC_REQUEST_OK == retState )
        {
            retState = OtfDec_Reg_Wait_RegionRegVal( periphId,
                                                     regionId,
                                                     OTFDEC_REGION_REG_END,
                                                     OTFDEC_REG_ADDR_MASK,
                                                     endValue );
        }
        else
        {
            /* Previous step failed */
        }
    }
    else
    {
        /* Invalid engine or region, nothing is written */
        retState = OTFDEC_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Reads the start address of a region (the hardware keeps the bits 27:12).
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 *
 * \return Start address, zero for an invalid engine or region.
 */
otfDec_Address_t OtfDec_Reg_Get_RegionStart( otfDec_PeriphId_t periphId,
                                             otfDec_RegionId_t regionId )
{
    return ( OtfDec_Get_RegionRegVal( periphId, regionId, OTFDEC_REGION_REG_START, OTFDEC_REG_ADDR_MASK ) );
}


/**
 * \brief Reads the end address of a region (the hardware keeps the bits 27:12, the bits 11:0 are read as ones).
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 *
 * \return End address, zero for an invalid engine or region.
 */
otfDec_Address_t OtfDec_Reg_Get_RegionEnd( otfDec_PeriphId_t periphId,
                                           otfDec_RegionId_t regionId )
{
    return ( OtfDec_Get_RegionRegVal( periphId, regionId, OTFDEC_REGION_REG_END, OTFDEC_REG_ADDR_MASK ) );
}


/**
 * \brief Writes the nonce of a region and verifies it by read-back.
 *
 * \param periphId  [in]: Engine
 * \param regionId  [in]: Region of the engine
 * \param nonceHigh [in]: Bits 63:32 of the nonce (NONCER1)
 * \param nonceLow  [in]: Bits 31:0 of the nonce (NONCER0)
 *
 * \return Returns \ref OTFDEC_REQUEST_OK if the values read back within the timeout. Returns
 *         \ref OTFDEC_REQUEST_ERROR for an invalid engine or region, or when the read-back does not
 *         match (e.g. a locked region).
 */
otfDec_RequestState_t OtfDec_Reg_Set_RegionNonce( otfDec_PeriphId_t periphId,
                                                  otfDec_RegionId_t regionId,
                                                  otfDec_Word_t nonceHigh,
                                                  otfDec_Word_t nonceLow )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

    if( ( OTFDEC_PERIPH_CNT > periphId ) &&
        ( OTFDEC_REGION_CNT > regionId )    )
    {
        OtfDec_Write_RegionRegVal( periphId, regionId, OTFDEC_REGION_REG_NONCER0, nonceLow  );
        OtfDec_Write_RegionRegVal( periphId, regionId, OTFDEC_REGION_REG_NONCER1, nonceHigh );

        retState = OtfDec_Reg_Wait_RegionRegVal( periphId, regionId, OTFDEC_REGION_REG_NONCER0, UINT32_MAX, nonceLow );

        if( OTFDEC_REQUEST_OK == retState )
        {
            retState = OtfDec_Reg_Wait_RegionRegVal( periphId,
                                                     regionId,
                                                     OTFDEC_REGION_REG_NONCER1,
                                                     UINT32_MAX,
                                                     nonceHigh );
        }
        else
        {
            /* Previous step failed */
        }
    }
    else
    {
        /* Invalid engine or region, nothing is written */
        retState = OTFDEC_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Enables or disables the decryption of a region and verifies it by read-back.
 *
 * \param periphId    [in]: Engine
 * \param regionId    [in]: Region of the engine
 * \param enableState [in]: Required state of the decryption
 *
 * \return Returns \ref OTFDEC_REQUEST_OK if the value read back within the timeout. Returns
 *         \ref OTFDEC_REQUEST_ERROR for an invalid engine or region, or when the read-back does not
 *         match (e.g. a locked region).
 */
otfDec_RequestState_t OtfDec_Reg_Set_RegionEnable( otfDec_PeriphId_t periphId,
                                                   otfDec_RegionId_t regionId,
                                                   otfDec_FunctionState_t enableState )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

    if( ( OTFDEC_PERIPH_CNT > periphId ) &&
        ( OTFDEC_REGION_CNT > regionId )    )
    {
        uint32_t enableValue = 0u;

        if( OTFDEC_FUNCTION_ACTIVE == enableState )
        {
            enableValue = OTFDEC_REG_CONFIGR_REG_EN;
        }
        else
        {
            enableValue = 0u;
        }

        OtfDec_Set_RegionRegVal( periphId, regionId, OTFDEC_REGION_REG_CFGR, OTFDEC_REG_CONFIGR_REG_EN, enableValue );

        retState = OtfDec_Reg_Wait_RegionRegVal( periphId,
                                                 regionId,
                                                 OTFDEC_REGION_REG_CFGR,
                                                 OTFDEC_REG_CONFIGR_REG_EN,
                                                 enableValue );
    }
    else
    {
        /* Invalid engine or region, nothing is written */
        retState = OTFDEC_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Reads the enable bit of a region.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 *
 * \return \ref OTFDEC_FUNCTION_ACTIVE if the decryption is enabled, otherwise \ref OTFDEC_FUNCTION_INACTIVE
 *         (also for an invalid engine or region).
 */
otfDec_FunctionState_t OtfDec_Reg_Get_RegionEnable( otfDec_PeriphId_t periphId,
                                                    otfDec_RegionId_t regionId )
{
    otfDec_FunctionState_t retState = OTFDEC_FUNCTION_INACTIVE;

    const otfDec_FlagState_t enableFlag = OtfDec_Get_FlagState( OtfDec_Get_RegionRegVal( periphId,
                                                                                         regionId,
                                                                                         OTFDEC_REGION_REG_CFGR,
                                                                                         OTFDEC_REG_CONFIGR_REG_EN ) );

    if( OTFDEC_FLAG_ACTIVE == enableFlag )
    {
        retState = OTFDEC_FUNCTION_ACTIVE;
    }
    else
    {
        retState = OTFDEC_FUNCTION_INACTIVE;
    }

    return ( retState );
}


/**
 * \brief Sets the lock of the configuration of a region (sets the lock of the key too) and verifies it.
 *
 * Both lock bits are set once and cleared by the reset of the engine only.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 *
 * \return Returns \ref OTFDEC_REQUEST_OK if both lock bits read back as set within the timeout. Returns
 *         \ref OTFDEC_REQUEST_ERROR for an invalid engine or region, or when the read-back does not match.
 */
otfDec_RequestState_t OtfDec_Reg_Set_ConfigLock( otfDec_PeriphId_t periphId,
                                                 otfDec_RegionId_t regionId )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

    if( ( OTFDEC_PERIPH_CNT > periphId ) &&
        ( OTFDEC_REGION_CNT > regionId )    )
    {
        OtfDec_Set_RegionRegVal( periphId,
                                 regionId,
                                 OTFDEC_REGION_REG_CFGR,
                                 OTFDEC_REG_CONFIGR_CONFIGLOCK,
                                 OTFDEC_REG_CONFIGR_CONFIGLOCK );

        retState = OtfDec_Reg_Wait_RegionRegVal( periphId,
                                                 regionId,
                                                 OTFDEC_REGION_REG_CFGR,
                                                 OTFDEC_REG_CFGR_LOCK_MASK,
                                                 OTFDEC_REG_CFGR_LOCK_MASK );
    }
    else
    {
        /* Invalid engine or region, nothing is written */
        retState = OTFDEC_REQUEST_ERROR;
    }

    return ( retState );
}


/**
 * \brief Reads the lock bits of a region.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 *
 * \return \ref OTFDEC_LOCK_CONFIG if the configuration is locked, \ref OTFDEC_LOCK_KEY if only the key
 *         is locked, otherwise \ref OTFDEC_LOCK_NONE (also for an invalid engine or region).
 */
otfDec_LockState_t OtfDec_Reg_Get_LockState( otfDec_PeriphId_t periphId,
                                             otfDec_RegionId_t regionId )
{
    otfDec_LockState_t retState = OTFDEC_LOCK_NONE;

    const uint32_t           configBits = OtfDec_Get_RegionRegVal( periphId,
                                                                   regionId,
                                                                   OTFDEC_REGION_REG_CFGR,
                                                                   OTFDEC_REG_CONFIGR_CONFIGLOCK );
    const uint32_t           keyBits    = OtfDec_Get_RegionRegVal( periphId,
                                                                   regionId,
                                                                   OTFDEC_REGION_REG_CFGR,
                                                                   OTFDEC_REG_CONFIGR_KEYLOCK );
    const otfDec_FlagState_t configFlag = OtfDec_Get_FlagState( configBits );
    const otfDec_FlagState_t keyFlag    = OtfDec_Get_FlagState( keyBits );

    if( OTFDEC_FLAG_ACTIVE == configFlag )
    {
        retState = OTFDEC_LOCK_CONFIG;
    }
    else if( OTFDEC_FLAG_ACTIVE == keyFlag )
    {
        retState = OTFDEC_LOCK_KEY;
    }
    else
    {
        retState = OTFDEC_LOCK_NONE;
    }

    return ( retState );
}

/* ========================= LOCAL FUNCTIONS ================================ */

/**
 * \brief Returns the address of a register of an engine.
 *
 * \param periphId [in]: Engine
 * \param regId    [in]: OTFDEC register ID
 *
 * \return Address of the register, \ref OTFDEC_NULL_PTR for an invalid engine or register ID.
 */
static volatile uint32_t * OtfDec_Get_RegAddr( otfDec_PeriphId_t periphId,
                                               otfDec_RegId_t regId )
{
    volatile uint32_t * retAddr = OTFDEC_NULL_PTR;

    if( ( OTFDEC_PERIPH_CNT > periphId ) &&
        ( OTFDEC_REG_CNT    > regId    )    )
    {
        volatile uint32_t * const periphRegs = (volatile uint32_t *)otfDec_PeriphLut[ periphId ];

        retAddr = &periphRegs[ otfDec_RegIndexLut[ regId ] ];
    }
    else
    {
        /* Invalid engine or register ID, no address */
        retAddr = OTFDEC_NULL_PTR;
    }

    return ( retAddr );
}


/**
 * \brief Returns the address of a register of a region.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 * \param regId    [in]: Region register ID
 *
 * \return Address of the register, \ref OTFDEC_NULL_PTR for an invalid engine, region or register ID.
 */
static volatile uint32_t * OtfDec_Get_RegionRegAddr( otfDec_PeriphId_t periphId,
                                                     otfDec_RegionId_t regionId,
                                                     otfDec_RegionRegId_t regId )
{
    volatile uint32_t * retAddr = OTFDEC_NULL_PTR;

    if( ( OTFDEC_PERIPH_CNT     > periphId ) &&
        ( OTFDEC_REGION_CNT     > regionId ) &&
        ( OTFDEC_REGION_REG_CNT > regId    )    )
    {
        const uintptr_t           regionBase = ( (uintptr_t)otfDec_PeriphLut[ periphId ] +
                                                 OTFDEC_REG_REGION_OFFSET +
                                                 ( OTFDEC_REG_REGION_STRIDE * (uint32_t)regionId ) );
        volatile uint32_t * const regionRegs = (volatile uint32_t *)regionBase;

        retAddr = &regionRegs[ otfDec_RegionRegIndexLut[ regId ] ];
    }
    else
    {
        /* Invalid engine, region or register ID, no address */
        retAddr = OTFDEC_NULL_PTR;
    }

    return ( retAddr );
}


/**
 * \brief Waits (bounded loop) until the masked value of a register of an engine equals the required value.
 *
 * \param periphId [in]: Engine
 * \param regId    [in]: OTFDEC register ID
 * \param regMask  [in]: Mask to apply to the register
 * \param regValue [in]: Required value
 *
 * \return \ref OTFDEC_REQUEST_OK if the value was read within the timeout, otherwise \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Reg_Wait_RegVal( otfDec_PeriphId_t periphId,
                                                     otfDec_RegId_t regId,
                                                     uint32_t regMask,
                                                     uint32_t regValue )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

    for( uint32_t iterationCnt = 0u; OTFDEC_REG_READBACK_TIMEOUT_RAW > iterationCnt; iterationCnt++ )
    {
        const uint32_t readValue = OtfDec_Get_RegVal( periphId, regId, regMask );

        if( ( regValue & regMask ) == readValue )
        {
            retState = OTFDEC_REQUEST_OK;
            break;
        }
        else
        {
            /* Register has not been updated yet */
            retState = OTFDEC_REQUEST_ERROR;
        }
    }

    return ( retState );
}


/**
 * \brief Waits (bounded loop) until the masked value of a register of a region equals the required value.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region of the engine
 * \param regId    [in]: Region register ID
 * \param regMask  [in]: Mask to apply to the register
 * \param regValue [in]: Required value
 *
 * \return \ref OTFDEC_REQUEST_OK if the value was read within the timeout, otherwise \ref OTFDEC_REQUEST_ERROR.
 */
static otfDec_RequestState_t OtfDec_Reg_Wait_RegionRegVal( otfDec_PeriphId_t periphId,
                                                           otfDec_RegionId_t regionId,
                                                           otfDec_RegionRegId_t regId,
                                                           uint32_t regMask,
                                                           uint32_t regValue )
{
    otfDec_RequestState_t retState = OTFDEC_REQUEST_ERROR;

    for( uint32_t iterationCnt = 0u; OTFDEC_REG_READBACK_TIMEOUT_RAW > iterationCnt; iterationCnt++ )
    {
        const uint32_t readValue = OtfDec_Get_RegionRegVal( periphId, regionId, regId, regMask );

        if( ( regValue & regMask ) == readValue )
        {
            retState = OTFDEC_REQUEST_OK;
            break;
        }
        else
        {
            /* Register has not been updated yet */
            retState = OTFDEC_REQUEST_ERROR;
        }
    }

    return ( retState );
}

#else /* OTFDEC1 */

/** \brief The device line has no OTFDEC engine, the component has no register to access */
typedef uint8_t otfDec_RegNoEngine_t;

#endif /* OTFDEC1 */
