/**
 * \author Mr.Nobody
 * \file OtfDec_Reg.h
 * \ingroup OtfDec
 * \brief OtfDec module Reg component header file.
 *
 * This component contains functionality for register operations. It is private
 * to the module (the register access is not shared with other modules).
 *
 */

#ifndef OTFDEC_OTFDEC_REG_H
#define OTFDEC_OTFDEC_REG_H

#ifdef __cplusplus
extern "C" {
#endif

/* ============================= INCLUDES =================================== */
#include "OtfDec_Types.h"                   /* Module types definition        */
#include "OtfDec.h"                         /* Word type of the key           */
/* ============================= TYPEDEFS =================================== */

/** \brief List of OTFDEC registers of an engine (the same list on every engine) */
typedef enum
{
    OTFDEC_REG_CR  = 0u, /**< OTFDEC control register                       */
    OTFDEC_REG_PRIVCFGR, /**< OTFDEC privileged access control register     */
    OTFDEC_REG_ISR     , /**< OTFDEC interrupt status register              */
    OTFDEC_REG_ICR     , /**< OTFDEC interrupt clear register               */
    OTFDEC_REG_IER     , /**< OTFDEC interrupt enable register              */
    OTFDEC_REG_CNT       /**< Count of available OTFDEC registers           */
}   otfDec_RegId_t;


/** \brief List of registers of a region (the same list on every region of every engine) */
typedef enum
{
    OTFDEC_REGION_REG_CFGR  = 0u, /**< Region configuration register      */
    OTFDEC_REGION_REG_START     , /**< Region start address register      */
    OTFDEC_REGION_REG_END       , /**< Region end address register        */
    OTFDEC_REGION_REG_NONCER0   , /**< Region nonce register 0 (low)      */
    OTFDEC_REGION_REG_NONCER1   , /**< Region nonce register 1 (high)     */
    OTFDEC_REGION_REG_KEYR0     , /**< Region key register 0 (write only) */
    OTFDEC_REGION_REG_KEYR1     , /**< Region key register 1 (write only) */
    OTFDEC_REGION_REG_KEYR2     , /**< Region key register 2 (write only) */
    OTFDEC_REGION_REG_KEYR3     , /**< Region key register 3 (write only) */
    OTFDEC_REGION_REG_CNT         /**< Count of registers of a region     */
}   otfDec_RegionRegId_t;


/** \brief Type used to store a bit mask of \ref otfDec_Error_t items (the flag bits of the hardware) */
typedef uint32_t otfDec_ErrorMask_t;

/* ========================= SYMBOLIC CONSTANTS ============================= */

/** Number of 32-bit words of the key (KEYR0 - KEYR3) */
#define OTFDEC_REG_KEY_WORD_CNT             ( 4u )

/** Mask of the address bits which the hardware keeps (the four most significant bits are not used) */
#define OTFDEC_REG_ADDR_MASK                ( 0x0FFFFFFFu )

/* ========================= EXPORTED MACROS ================================ */

/* ========================= EXPORTED VARIABLES ============================= */

/* ======================== EXPORTED FUNCTIONS ============================== */

/* ---------------------------- Generic accessors --------------------------- */

void                        OtfDec_Set_RegVal           ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegId_t regId,
                                                          uint32_t regMask,
                                                          uint32_t regValue );
uint32_t                    OtfDec_Get_RegVal           ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegId_t regId,
                                                          uint32_t regMask );
void                        OtfDec_Write_RegVal         ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegId_t regId,
                                                          uint32_t regValue );

void                        OtfDec_Set_RegionRegVal     ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId,
                                                          otfDec_RegionRegId_t regId,
                                                          uint32_t regMask,
                                                          uint32_t regValue );
uint32_t                    OtfDec_Get_RegionRegVal     ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId,
                                                          otfDec_RegionRegId_t regId,
                                                          uint32_t regMask );
void                        OtfDec_Write_RegionRegVal   ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId,
                                                          otfDec_RegionRegId_t regId,
                                                          uint32_t regValue );

otfDec_FlagState_t          OtfDec_Get_FlagState        ( uint32_t flagBits );

/* ----------------------------- Register protocol -------------------------- */

otfDec_RequestState_t       OtfDec_Reg_Set_IrqMask      ( otfDec_PeriphId_t periphId,
                                                          otfDec_ErrorMask_t irqMask );

otfDec_ErrorMask_t          OtfDec_Reg_Get_Errors       ( otfDec_PeriphId_t periphId );
void                        OtfDec_Reg_Clear_Errors     ( otfDec_PeriphId_t periphId,
                                                          otfDec_ErrorMask_t errors );

otfDec_RequestState_t       OtfDec_Reg_Set_RegionMode   ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId,
                                                          otfDec_Mode_t mode,
                                                          otfDec_Version_t version );

void                        OtfDec_Reg_Write_Key        ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId,
                                                          const otfDec_Word_t * const keyWords );
otfDec_Crc_t                OtfDec_Reg_Get_KeyCrc       ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId );

otfDec_RequestState_t       OtfDec_Reg_Set_RegionRange  ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId,
                                                          otfDec_Address_t startAddress,
                                                          otfDec_Address_t endAddress );
otfDec_Address_t            OtfDec_Reg_Get_RegionStart  ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId );
otfDec_Address_t            OtfDec_Reg_Get_RegionEnd    ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId );

otfDec_RequestState_t       OtfDec_Reg_Set_RegionNonce  ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId,
                                                          otfDec_Word_t nonceHigh,
                                                          otfDec_Word_t nonceLow );

otfDec_RequestState_t       OtfDec_Reg_Set_RegionEnable ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId,
                                                          otfDec_FunctionState_t enableState );
otfDec_FunctionState_t      OtfDec_Reg_Get_RegionEnable ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId );

otfDec_RequestState_t       OtfDec_Reg_Set_ConfigLock   ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId );
otfDec_LockState_t          OtfDec_Reg_Get_LockState    ( otfDec_PeriphId_t periphId,
                                                          otfDec_RegionId_t regionId );

#ifdef __cplusplus
}
#endif

#endif /* OTFDEC_OTFDEC_REG_H */
