/**
 * \author Mr.Nobody
 * \file OtfDec.h
 * \ingroup OtfDec
 * \brief OtfDec module common functionality header file.
 *
 * This file contains the common functionality used internally by the module,
 * and shall provide interface between the module and the application.
 *
 */

#ifndef OTFDEC_OTFDEC_H
#define OTFDEC_OTFDEC_H

#ifdef __cplusplus
extern "C" {
#endif

/* ============================= INCLUDES =================================== */
#include "OtfDec_Types.h"                   /* Module types definitions       */
/* ============================= TYPEDEFS =================================== */

/** \brief Type used to store a 32-bit word of the key, the nonce or the CRC calculation */
typedef uint32_t otfDec_Word_t;

/* ========================= SYMBOLIC CONSTANTS ============================= */

/* ========================= EXPORTED MACROS ================================ */

/* ========================= EXPORTED VARIABLES ============================= */

/* ======================== EXPORTED FUNCTIONS ============================== */

#ifdef __cplusplus
}
#endif

#endif /* OTFDEC_OTFDEC_H */
