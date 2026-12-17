/**
 * \author Mr.Nobody
 * \file OtfDec_Port.h
 * \ingroup OtfDec
 * \brief OtfDec module public functionality
 *
 * This file contains all available public functionality, any other files shall
 * not used outside of the module.
 *
 */

#ifndef OTFDEC_OTFDEC_PORT_H
#define OTFDEC_OTFDEC_PORT_H

#ifdef __cplusplus
extern "C" {
#endif

/* ============================== INCLUDES ================================== */
#include "OtfDec_Types.h"                   /* Module types definition        */
/* ============================== TYPEDEFS ================================== */

/* ========================== SYMBOLIC CONSTANTS ============================ */

/* ========================== EXPORTED MACROS =============================== */

/* ========================== EXPORTED VARIABLES ============================ */

/* ========================= EXPORTED FUNCTIONS ============================= */

otfDec_ModuleVersion_t      OtfDec_Get_ModuleVersion        ( void );

otfDec_RequestState_t       OtfDec_Init                     ( const otfDec_Config_t * const otfDecConfig );
otfDec_RequestState_t       OtfDec_Deinit                   ( otfDec_PeriphId_t periphId );
void                        OtfDec_Task                     ( void );

otfDec_RequestState_t       OtfDec_Get_DefaultConfig        ( otfDec_Config_t * const otfDecConfig );

/* --------------------------------- Regions -------------------------------- */

otfDec_RequestState_t       OtfDec_Set_RegionConfig         ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId,
                                                              const otfDec_RegionConfig_t * const regionConfig );
otfDec_RequestState_t       OtfDec_Set_RegionActive         ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId );
otfDec_RequestState_t       OtfDec_Set_RegionInactive       ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId );
otfDec_RequestState_t       OtfDec_Get_RegionState          ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId,
                                                              otfDec_RegionState_t * const regionState );
otfDec_RequestState_t       OtfDec_Get_KeyCrc               ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId,
                                                              otfDec_Crc_t * const keyCrc );

/* -------------------------------- Protection ------------------------------ */

otfDec_RequestState_t       OtfDec_Set_RegionLock           ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId );
otfDec_RequestState_t       OtfDec_Get_LockState            ( otfDec_PeriphId_t periphId,
                                                              otfDec_RegionId_t regionId,
                                                              otfDec_LockState_t * const lockState );

/* -------------------------------- Interrupts ------------------------------ */

otfDec_RequestState_t       OtfDec_Set_IrqPriority          ( otfDec_PeriphId_t periphId,
                                                              otfDec_IrqPrio_t irqPrio );
otfDec_RequestState_t       OtfDec_Get_IrqPriority          ( otfDec_PeriphId_t periphId,
                                                              otfDec_IrqPrio_t * const irqPrio );

#ifdef __cplusplus
}
#endif

#endif /* OTFDEC_OTFDEC_PORT_H */
