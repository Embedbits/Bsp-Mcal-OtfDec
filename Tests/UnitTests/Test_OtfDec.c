/**
 * \author Mr.Nobody
 * \file Test_OtfDec.c
 * \ingroup OtfDec
 * \brief Unit tests of On-the-fly decryption engine (OTFDEC) module.
 *
 * OtfDec.c and OtfDec_Reg.c are compiled unchanged, OTFDEC registers are emulated by RegMem, RCC,
 * NVIC and Flash modules are mocked by CMock. The same source is built twice: "OtfDec" is the
 * nonsecure state build (the module asks the Flash module for the TrustZone state), "OtfDecSecure"
 * is the secure state build (__ARM_FEATURE_CMSE is 3, the Flash module is not asked). The tests of
 * the nonsecure TrustZone behaviour are ignored in the secure build.
 *
 * A device line without the engine (no OTFDEC1) runs the test of the missing peripheral, the tests of
 * the peripheral are ignored there (the first statement of the test).
 *
 * Values used by the tests: the key 00 01 02 ... 0F has the words KEYR3 = 0x00010203 ... KEYR0 =
 * 0x0C0D0E0F and the key CRC 0xCC (the algorithm of the reference manual, calculated outside of the
 * module by a separate transcription). The second key has the CRC 0x17.
 *
 * \note Limitations of the register emulation (RegMem registers are plain memory):
 *       - The key CRC is computed by the hardware: the HW model of RegMem (UtOd_HwModel) sets the
 *         key CRC of the configuration register from the key registers after every store (the model
 *         is the reference code of the reference manual).
 *       - The flags of the status register are cleared by writing 1 to the clear register on HW. The
 *         emulated clear register keeps the last written value, tests check the value written by
 *         the module, the flags in the status register stay set.
 *       - The lock bits are set once on HW, the key registers are write only and the key CRC and the
 *         key are cleared by a change of the mode, none of it is emulated: the module checks the
 *         lock and the region state before it writes.
 *       - A register value which HW would not accept (read-back mismatch) is created by the HW model
 *         which clears the configured bits after every store.
 *       - Every test case is executed in its own process (CTest), the runtime data of the module
 *         start from the reset state in every test.
 */

/* ============================= INCLUDES =================================== */
#include "unity.h"                          /* Unity testing framework        */
#include "RegMem.h"                         /* Register memory emulation      */
#include "OtfDec_Port.h"                    /* Module under test              */
#include "OtfDec_Reg.h"                     /* Register access (bounds tests) */
#include "MockRcc_Port.h"                   /* RCC module mock                */
#include "MockNvic_Port.h"                  /* NVIC module mock               */
#include "MockFlash_Port.h"                 /* Flash module mock              */
#include "Stm32.h"                          /* OTFDEC registers definition    */
/* ============================= TYPEDEFS =================================== */

/** \brief Invalid region description and the reason why it is invalid, used by the validation test */
typedef struct
{
    otfDec_Address_t StartAddress; /**< Start address of the description */
    otfDec_Address_t EndAddress;   /**< End address of the description   */
    otfDec_Mode_t    Mode;         /**< Mode of the description          */
}   utOtfDec_InvalidItem_t;

/* ======================= FORWARD DECLARATIONS ============================= */

static nvic_RequestState_t  UtOd_NvicSetHandlerStub    ( nvic_PeriphIrqList_t irqId,
                                                             const nvic_IsrCallback_t irqHandler,
                                                             int callCnt );
static void                 UtOd_ErrorCallback         ( otfDec_PeriphId_t periphId,
                                                             otfDec_Error_t errorMask );

static volatile uint32_t *  UtOd_Get_GlobalAddr        ( otfDec_PeriphId_t periphId,
                                                             uint32_t offset );
static volatile uint32_t *  UtOd_Get_RegionAddr        ( otfDec_PeriphId_t periphId,
                                                             otfDec_RegionId_t regionId,
                                                             uint32_t offset );
static uint32_t             UtOd_Get_Glb            ( otfDec_PeriphId_t periphId,
                                                             uint32_t offset );
static uint32_t             UtOd_Get_Enable         ( otfDec_PeriphId_t periphId,
                                                      otfDec_RegionId_t regionId );
static uint32_t             UtOd_Get_Reg            ( otfDec_PeriphId_t periphId,
                                                             otfDec_RegionId_t regionId,
                                                             uint32_t offset );
static void                 UtOd_Set_Glb            ( otfDec_PeriphId_t periphId,
                                                             uint32_t offset,
                                                             uint32_t value );
static void                 UtOd_Set_Reg            ( otfDec_PeriphId_t periphId,
                                                             otfDec_RegionId_t regionId,
                                                             uint32_t offset,
                                                             uint32_t value );
static void                 UtOd_Preset_Active         ( otfDec_PeriphId_t periphId,
                                                             otfDec_RegionId_t regionId,
                                                             otfDec_Address_t startAddress,
                                                             otfDec_Address_t endAddress );

static otfDec_Config_t      UtOd_Get_Config            ( otfDec_PeriphId_t periphId );
static otfDec_Config_t      UtOd_Get_IrqConfig         ( otfDec_PeriphId_t periphId );
static otfDec_RegionConfig_t UtOd_Get_RegionCfg    ( otfDec_PeriphId_t periphId,
                                                             otfDec_RegionId_t regionId );
static void                 UtOd_Fill_KeySeq           ( uint8_t * const key );
static void                 UtOd_Fill_KeyB             ( uint8_t * const key );

static void                 UtOd_Expect_Flash          ( flash_FunctionState_t tzState );
static void                 UtOd_Expect_Init           ( otfDec_PeriphId_t periphId,
                                                             otfDec_FunctionState_t irqState );
static void                 UtOd_Init_Default          ( otfDec_PeriphId_t periphId );
static void                 UtOd_Init_Irq              ( otfDec_PeriphId_t periphId );
static void                 UtOd_Config_Region         ( otfDec_PeriphId_t periphId,
                                                             otfDec_RegionId_t regionId );

static uint32_t             UtOd_Calc_RefCrc           ( const uint32_t * const keyWords );
static void                 UtOd_HwModel               ( void );
static void                 UtOd_Start_Model           ( uint32_t crcXor,
                                                             uint32_t clearOffset,
                                                             uint32_t clearMask );
static void                 UtOd_Assert_NoWrite        ( otfDec_PeriphId_t periphId,
                                                             otfDec_RegionId_t regionId );

/* ========================= SYMBOLIC CONSTANTS ============================= */

/** Expected version of the module */
#define UT_OD_VERSION_MAJOR             ( 0u )
#define UT_OD_VERSION_MINOR             ( 1u )
#define UT_OD_VERSION_PATCH             ( 0u )

/** Engines, clock and interrupt of the engines (an engine of the line only) */
#if defined(OTFDEC1)
#define UT_OD_PERIPH_1                  ( OTFDEC_PERIPH_1 )
#define UT_OD_RCC_1                     ( RCC_PERIPH_OTFDEC1 )
#define UT_OD_IRQ_1                     ( NVIC_PERIPH_IRQ_OTFDEC1 )
#define UT_OD_BASE_1                    ( OTFDEC1_BASE )
#define UT_OD_REQUIRE_ENGINE()          ( (void)0 )
#define UT_OD_PERIPH_CNT_1              ( 1u )
#else
#define UT_OD_PERIPH_1                  ( OTFDEC_PERIPH_CNT )
#define UT_OD_RCC_1                     ( (rcc_PeriphId_t)0 )
#define UT_OD_IRQ_1                     ( (nvic_PeriphIrqList_t)0 )
#define UT_OD_BASE_1                    ( 0u )
#define UT_OD_REQUIRE_ENGINE()          TEST_IGNORE_MESSAGE( "Device line without the OTFDEC peripheral" )
#define UT_OD_PERIPH_CNT_1              ( 0u )
#endif

#if defined(OTFDEC2)
#define UT_OD_PERIPH_2                  ( OTFDEC_PERIPH_2 )
#define UT_OD_RCC_2                     ( RCC_PERIPH_OTFDEC2 )
#define UT_OD_IRQ_2                     ( NVIC_PERIPH_IRQ_OTFDEC2 )
#define UT_OD_BASE_2                    ( OTFDEC2_BASE )
#define UT_OD_REQUIRE_ENGINE_2()        ( (void)0 )
#define UT_OD_PERIPH_CNT_2              ( 1u )
#else
#define UT_OD_PERIPH_2                  ( OTFDEC_PERIPH_CNT )
#define UT_OD_RCC_2                     ( (rcc_PeriphId_t)0 )
#define UT_OD_IRQ_2                     ( (nvic_PeriphIrqList_t)0 )
#define UT_OD_BASE_2                    ( 0u )
#define UT_OD_REQUIRE_ENGINE_2()        TEST_IGNORE_MESSAGE( "Device line without the second OTFDEC peripheral" )
#define UT_OD_PERIPH_CNT_2              ( 0u )
#endif

/** Secure build: the Flash module is not asked for the TrustZone state */
#if defined(__ARM_FEATURE_CMSE) && \
    ( 3 == __ARM_FEATURE_CMSE )
#define UT_OD_REQUIRE_NONSECURE()       TEST_IGNORE_MESSAGE( "The test needs the nonsecure state build" )
#define UT_OD_FLASH_CALLS               ( 0u )
#else
#define UT_OD_REQUIRE_NONSECURE()       ( (void)0 )
#define UT_OD_FLASH_CALLS               ( 1u )
#endif

/** First address of the memory-mapped window of the OCTOSPI1 and OCTOSPI2 interface and the window size */
#define UT_OD_WINDOW_1                  ( 0x90000000u )
#define UT_OD_WINDOW_2                  ( 0x70000000u )
#define UT_OD_WINDOW_SIZE               ( 0x10000000u )

/** Size of the test regions (64 KB), the offset of the second region and the 4 KB block */
#define UT_OD_REGION_SIZE               ( 0x10000u )
#define UT_OD_BLOCK_SIZE                ( 0x1000u )

/** Version, interrupt priority and the nonce of the test region */
#define UT_OD_VERSION                   ( 0x1234u )
#define UT_OD_IRQ_PRIO                  ( 5u )
#define UT_OD_NONCE_FIRST               ( 1u )
#define UT_OD_NONCE_HIGH                ( 0x01020304u )
#define UT_OD_NONCE_LOW                 ( 0x05060708u )

/** Words of the sequential key (bytes 00 .. 0F) and its key CRC (reference manual algorithm) */
#define UT_OD_KEYSEQ_R0                 ( 0x0C0D0E0Fu )
#define UT_OD_KEYSEQ_R1                 ( 0x08090A0Bu )
#define UT_OD_KEYSEQ_R2                 ( 0x04050607u )
#define UT_OD_KEYSEQ_R3                 ( 0x00010203u )
#define UT_OD_KEYSEQ_CRC                ( 0xCCu )

/** Words of the second key and its key CRC (reference manual algorithm) */
#define UT_OD_KEYB_R0                   ( 0xFFFFFFFFu )
#define UT_OD_KEYB_R1                   ( 0x12345678u )
#define UT_OD_KEYB_R2                   ( 0x00000000u )
#define UT_OD_KEYB_R3                   ( 0xDEADBEEFu )
#define UT_OD_KEYB_CRC                  ( 0x17u )

/** Number of words of the key, bytes of a word and bits of a byte */
#define UT_OD_KEY_WORDS                 ( 4u )
#define UT_OD_WORD_BYTES                ( 4u )
#define UT_OD_BYTE_BITS                 ( 8u )

/** Offsets of the registers of the engine */
#define UT_OD_CR_OFFS                   ( 0x000u )
#define UT_OD_PRIVCFGR_OFFS             ( 0x010u )
#define UT_OD_ISR_OFFS                  ( 0x300u )
#define UT_OD_ICR_OFFS                  ( 0x304u )
#define UT_OD_IER_OFFS                  ( 0x308u )

/** Offset of the first region and of the next regions, offsets of the registers of a region */
#define UT_OD_REGION_OFFS               ( 0x20u )
#define UT_OD_REGION_STRIDE             ( 0x30u )
#define UT_OD_CFGR_OFFS                 ( 0x00u )
#define UT_OD_START_OFFS                ( 0x04u )
#define UT_OD_END_OFFS                  ( 0x08u )
#define UT_OD_NONCER0_OFFS              ( 0x0Cu )
#define UT_OD_NONCER1_OFFS              ( 0x10u )
#define UT_OD_KEYR0_OFFS                ( 0x14u )
#define UT_OD_KEYR3_OFFS                ( 0x20u )

/** Bits of the region configuration register */
#define UT_OD_CFGR_REG_EN               ( 0x00000001u )
#define UT_OD_CFGR_CONFIGLOCK           ( 0x00000002u )
#define UT_OD_CFGR_KEYLOCK              ( 0x00000004u )
#define UT_OD_CFGR_LOCKS                ( UT_OD_CFGR_CONFIGLOCK | UT_OD_CFGR_KEYLOCK )
#define UT_OD_CFGR_ACTIVE_LOCKED        ( UT_OD_CFGR_REG_EN | UT_OD_CFGR_LOCKS )
#define UT_OD_CFGR_MODE_DEFAULT         ( 0x00000020u )
#define UT_OD_CFGR_MODE_ENHANCED        ( 0x00000030u )
#define UT_OD_CFGR_MODE_MASK            ( 0x00000030u )
#define UT_OD_CFGR_KEYCRC_POS           ( 8u )
#define UT_OD_CFGR_KEYCRC_MASK          ( 0x0000FF00u )
#define UT_OD_CFGR_VERSION_POS          ( 16u )

/** Interrupt flag and enable bits (the same bits of the status, clear and enable register) */
#define UT_OD_FLAG_SECURITY             ( 0x1u )
#define UT_OD_FLAG_EXECUTE_ONLY         ( 0x2u )
#define UT_OD_FLAG_KEY                  ( 0x4u )
#define UT_OD_FLAG_ALL                  ( 0x7u )

/** Bits kept by the address registers (bits 27:0) */
#define UT_OD_ADDR_MASK                 ( 0x0FFFFFFFu )

/** Value a register is preset with to see whether the module wrote it */
#define UT_OD_PRESET                    ( 0x00000000u )

/** Reference algorithm of the key CRC (reference manual): polynomial, final XOR, strobes, shifts */
#define UT_OD_CRC_POLY                  ( 0x07u )
#define UT_OD_CRC_XOR                   ( 0x55u )
#define UT_OD_CRC_STROBE_0              ( 0xAA55AA55u )
#define UT_OD_CRC_STROBE_1              ( 0x03u )
#define UT_OD_CRC_STROBE_2              ( 0x18u )
#define UT_OD_CRC_STROBE_3              ( 0xC0u )
#define UT_OD_CRC_HIGH_SHIFT            ( 24u )
#define UT_OD_CRC_MID_SHIFT             ( 16u )
#define UT_OD_CRC_LOW_SHIFT             ( 8u )
#define UT_OD_CRC_MSB_SHIFT             ( 7u )
#define UT_OD_WORD_BITS                 ( 32u )

/** Asserts the request state of a call */
#define UT_OD_ASSERT_OK( call )             TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, call )
#define UT_OD_ASSERT_ERR( call )            TEST_ASSERT_EQUAL( OTFDEC_REQUEST_ERROR, call )

/** Count of the items of an array */
#define UT_OD_COUNT( array )            ( sizeof( array ) / sizeof( ( array )[ 0u ] ) )

/* ========================== LOCAL VARIABLES =============================== */

/** Interrupt handler registered by the module and the interrupt it was registered for */
static nvic_IsrCallback_t               utOtfDec_Isr         = OTFDEC_NULL_PTR;
static nvic_PeriphIrqList_t             utOtfDec_IsrIrq      = 0;

/** Calls and the last arguments of the error callback */
static uint32_t                         utOtfDec_ErrorCnt    = 0u;
static otfDec_PeriphId_t                utOtfDec_LastPeriph  = OTFDEC_PERIPH_CNT;
static otfDec_Error_t                   utOtfDec_LastError   = OTFDEC_ERROR_NONE;

/** Behaviour of the HW model: change of the key CRC, the register and the bits which do not stay written */
static uint32_t                         utOtfDec_ModelCrcXor      = 0u;
static uint32_t                         utOtfDec_ModelClearOffset = 0u;
static uint32_t                         utOtfDec_ModelClearMask   = 0u;

/** Engine on which the HW model works */
static otfDec_PeriphId_t                utOtfDec_ModelPeriph      = OTFDEC_PERIPH_CNT;

/** Flash module answer, referenced by the mock until the mocked function is called */
static flash_TrustZoneState_t           utOtfDec_TzState;

/* ============================ TEST FIXTURE ================================ */

void setUp( void )
{
    TEST_ASSERT_EQUAL( REGMEM_REQUEST_OK, RegMem_Reset() );

    utOtfDec_Isr              = OTFDEC_NULL_PTR;
    utOtfDec_IsrIrq           = 0;
    utOtfDec_ErrorCnt         = 0u;
    utOtfDec_LastPeriph       = OTFDEC_PERIPH_CNT;
    utOtfDec_LastError        = OTFDEC_ERROR_NONE;
    utOtfDec_ModelCrcXor      = 0u;
    utOtfDec_ModelClearOffset = 0u;
    utOtfDec_ModelClearMask   = 0u;
    utOtfDec_ModelPeriph      = UT_OD_PERIPH_1;

    Nvic_Set_PeriphIrq_Handler_Stub( UtOd_NvicSetHandlerStub );
}


void tearDown( void )
{
    /* Mocks are verified by generated runner */
}

/* ========================== MODULE VERSION ================================ */

/**
 * \brief   OtfDec_Get_ModuleVersion() returns version of the module.
 *
 * \details Reads the module version structure.
 *
 * \par Expected results
 * - Version is 0.1.0 (Major 0, Minor 1, Patch 0), also on a line without the engine.
 */
void Ut_OtfDec_Get_ModuleVersion_ReturnsVersion( void )
{
    otfDec_ModuleVersion_t version = OtfDec_Get_ModuleVersion();

    TEST_ASSERT_EQUAL_UINT8( UT_OD_VERSION_MAJOR, version.Major );
    TEST_ASSERT_EQUAL_UINT8( UT_OD_VERSION_MINOR, version.Minor );
    TEST_ASSERT_EQUAL_UINT8( UT_OD_VERSION_PATCH, version.Patch );
}

/* =========================== DEVICE LINE ================================== */

/**
 * \brief   The list of the engines matches the device line.
 *
 * \details Compares the count of the list with the engines of the line: OTFDEC1 (OCTOSPI1) and
 *          OTFDEC2 (OCTOSPI2, STM32H5F4 and STM32H5F5 only).
 *
 * \par Expected results
 * - OTFDEC_PERIPH_CNT is the count of the engines defined by the device header (0, 1 or 2).
 */
void Ut_OtfDec_PeriphList_Count_MatchesDeviceLine( void )
{
    TEST_ASSERT_EQUAL_UINT32( ( UT_OD_PERIPH_CNT_1 + UT_OD_PERIPH_CNT_2 ), (uint32_t)OTFDEC_PERIPH_CNT );
}


/**
 * \brief   Every function returns the module error on a line without the engine.
 *
 * \details Calls all public functions on a device line without OTFDEC1 (the CMSIS instance macro).
 *
 * \par Expected results
 * - Every function returns OTFDEC_REQUEST_ERROR, the module version is returned, no mock is called.
 * - The test is ignored on the lines which have the engine.
 */
void Ut_OtfDec_AllFunctions_NoEngine_ReturnError( void )
{
#if defined(OTFDEC1)
    TEST_IGNORE_MESSAGE( "Device line with the OTFDEC peripheral" );
#else
    otfDec_Config_t       config;
    otfDec_RegionConfig_t regionConfig;
    otfDec_RegionState_t  regionState;
    otfDec_LockState_t    lockState;
    otfDec_Crc_t          keyCrc;
    otfDec_IrqPrio_t      irqPrio;

    UT_OD_ASSERT_ERR( OtfDec_Get_DefaultConfig( &config ) );
    UT_OD_ASSERT_ERR( OtfDec_Init( &config ) );
    UT_OD_ASSERT_ERR( OtfDec_Deinit( OTFDEC_PERIPH_CNT ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1, &regionConfig ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionActive( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1 ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionInactive( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1 ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_RegionState( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1, &regionState ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_KeyCrc( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1, &keyCrc ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionLock( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1 ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_LockState( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1, &lockState ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_IrqPriority( OTFDEC_PERIPH_CNT, UT_OD_IRQ_PRIO ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_IrqPriority( OTFDEC_PERIPH_CNT, &irqPrio ) );

    OtfDec_Task();
#endif
}

/* =========================== DEFAULT CONFIG =============================== */

/**
 * \brief   OtfDec_Get_DefaultConfig() fills default configuration.
 *
 * \details Reads default configuration, then calls the function with OTFDEC_NULL_PTR.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, the first engine, no callback, priority 0.
 * - OTFDEC_NULL_PTR pointer: OTFDEC_REQUEST_ERROR.
 */
void Ut_OtfDec_Get_DefaultConfig_ReturnsDefaults( void )
{
    otfDec_Config_t config;

    UT_OD_REQUIRE_ENGINE();

    UT_OD_ASSERT_OK( OtfDec_Get_DefaultConfig( &config ) );

    TEST_ASSERT_EQUAL( UT_OD_PERIPH_1, config.PeriphId );
    TEST_ASSERT_NULL( config.ErrorIsr );
    TEST_ASSERT_EQUAL_UINT32( 0u, config.IrqPriority );

    UT_OD_ASSERT_ERR( OtfDec_Get_DefaultConfig( OTFDEC_NULL_PTR ) );
}

/* ================================= INIT =================================== */

/**
 * \brief   OtfDec_Init() without callback enables the engine and verifies the interrupt enable bits.
 *
 * \details Presets the enable register with garbage, initializes the engine without the error callback.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, the clock is activated, the interrupt is deactivated and not used.
 * - The enable register is zero, all error flags are cleared (the clear register holds all flags).
 * - In the nonsecure build the Flash module is asked for the TrustZone state once.
 */
void Ut_OtfDec_Init_NoCallback_ConfiguresEngine( void )
{
    UT_OD_REQUIRE_ENGINE();

    UtOd_Set_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS, UT_OD_FLAG_ALL );

    UtOd_Expect_Init( UT_OD_PERIPH_1, OTFDEC_FUNCTION_INACTIVE );
    UT_OD_ASSERT_OK( OtfDec_Init( &(otfDec_Config_t){ .PeriphId = UT_OD_PERIPH_1 } ) );

    TEST_ASSERT_EQUAL_HEX32( 0u,                   UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_FLAG_ALL,   UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_ICR_OFFS ) );
    TEST_ASSERT_NULL( utOtfDec_Isr );
}


/**
 * \brief   OtfDec_Init() with callback configures and activates the interrupt.
 *
 * \details Initializes the engine with the error callback and the priority.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, the handler is registered for the interrupt of the engine, the priority is
 *   set, all three error interrupts are enabled in the enable register, the interrupt is activated.
 */
void Ut_OtfDec_Init_Callback_ActivatesInterrupt( void )
{
    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Irq( UT_OD_PERIPH_1 );

    TEST_ASSERT_EQUAL_HEX32( UT_OD_FLAG_ALL, UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS ) );
    TEST_ASSERT_NOT_NULL( utOtfDec_Isr );
    TEST_ASSERT_EQUAL( UT_OD_IRQ_1, utOtfDec_IsrIrq );
}


/**
 * \brief   OtfDec_Init() of the second engine uses the clock, the interrupt and the registers of the second engine.
 *
 * \details Initializes OTFDEC2 with the callback, the registers of OTFDEC1 are preset and must stay.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, the interrupt of OTFDEC2 is enabled in the enable register of OTFDEC2 only.
 * - The test is ignored on the lines without OTFDEC2.
 */
void Ut_OtfDec_Init_SecondEngine_UsesOwnResources( void )
{
    UT_OD_REQUIRE_ENGINE_2();

    UtOd_Init_Irq( UT_OD_PERIPH_2 );

    TEST_ASSERT_EQUAL_HEX32( UT_OD_FLAG_ALL, UtOd_Get_Glb( UT_OD_PERIPH_2, UT_OD_IER_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( 0u,                 UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS ) );
    TEST_ASSERT_EQUAL( UT_OD_IRQ_2, utOtfDec_IsrIrq );
}


/**
 * \brief   OtfDec_Init() refuses an invalid configuration.
 *
 * \details Calls the function with OTFDEC_NULL_PTR and with an engine out of the list.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR in both cases, no mock is called, no register is written.
 */
void Ut_OtfDec_Init_InvalidConfig_ReturnsError( void )
{
    otfDec_Config_t config = UtOd_Get_Config( OTFDEC_PERIPH_CNT );

    UT_OD_REQUIRE_ENGINE();

    UT_OD_ASSERT_ERR( OtfDec_Init( OTFDEC_NULL_PTR ) );
    UT_OD_ASSERT_ERR( OtfDec_Init( &config ) );
}


/**
 * \brief   OtfDec_Init() fails when the Flash module does not know the TrustZone state.
 *
 * \details The Flash mock reports an error (the Flash module is not initialized).
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR, the clock is not activated (no RCC call), the engine stays not initialized.
 * - The test is ignored in the secure build (the Flash module is not asked there).
 */
void Ut_OtfDec_Init_FlashStateUnknown_ReturnsError( void )
{
    otfDec_Config_t config = UtOd_Get_Config( UT_OD_PERIPH_1 );
    otfDec_Crc_t    keyCrc;

    UT_OD_REQUIRE_ENGINE();
    UT_OD_REQUIRE_NONSECURE();

    Flash_Get_TrustZoneState_ExpectAndReturn( OTFDEC_NULL_PTR, FLASH_REQUEST_ERROR );
    Flash_Get_TrustZoneState_IgnoreArg_state();

    UT_OD_ASSERT_ERR( OtfDec_Init( &config ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_1, &keyCrc ) );
}


/**
 * \brief   OtfDec_Init() fails when the clock cannot be activated.
 *
 * \details The RCC mock reports an error.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR, no NVIC call, no register written, the engine stays not initialized.
 */
void Ut_OtfDec_Init_ClockFails_ReturnsError( void )
{
    otfDec_Config_t config = UtOd_Get_Config( UT_OD_PERIPH_1 );
    otfDec_Crc_t    keyCrc;

    UT_OD_REQUIRE_ENGINE();

    UtOd_Set_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS, UT_OD_FLAG_ALL );

    UtOd_Expect_Flash( FLASH_FUNCTION_INACTIVE );
    Rcc_Set_PeriphActive_ExpectAndReturn( UT_OD_RCC_1, RCC_REQUEST_ERROR );

    UT_OD_ASSERT_ERR( OtfDec_Init( &config ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_FLAG_ALL, UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_1, &keyCrc ) );
}


/**
 * \brief   OtfDec_Init() deinitializes the engine when the interrupt cannot be deactivated.
 *
 * \details The NVIC mock reports an error for the first deactivation (the deactivation of the
 *          deinitialization which follows works).
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR, the engine is deinitialized (the getters report the error).
 */
void Ut_OtfDec_Init_NvicFails_DeinitializesAndReturnsError( void )
{
    otfDec_Config_t config = UtOd_Get_Config( UT_OD_PERIPH_1 );
    otfDec_Crc_t    keyCrc;

    UT_OD_REQUIRE_ENGINE();

    UtOd_Expect_Flash( FLASH_FUNCTION_INACTIVE );
    Rcc_Set_PeriphActive_ExpectAndReturn( UT_OD_RCC_1, RCC_REQUEST_OK );
    Nvic_Set_PeriphIrq_Inactive_ExpectAndReturn( UT_OD_IRQ_1, NVIC_REQUEST_ERROR );
    Nvic_Set_PeriphIrq_Inactive_ExpectAndReturn( UT_OD_IRQ_1, NVIC_REQUEST_OK );

    UT_OD_ASSERT_ERR( OtfDec_Init( &config ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_1, &keyCrc ) );
}


/**
 * \brief   OtfDec_Init() deinitializes the engine when the interrupt enable bits do not stay written.
 *
 * \details The HW model clears the enable register after every store (the read-back fails).
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR, the engine is deinitialized (the getters report the error).
 */
void Ut_OtfDec_Init_ReadBackMismatch_ReturnsError( void )
{
    otfDec_Config_t config = UtOd_Get_IrqConfig( UT_OD_PERIPH_1 );
    otfDec_Crc_t    keyCrc;

    UT_OD_REQUIRE_ENGINE();

    UtOd_Start_Model( 0u, UT_OD_IER_OFFS, UT_OD_FLAG_ALL );

    UtOd_Expect_Flash( FLASH_FUNCTION_INACTIVE );
    Rcc_Set_PeriphActive_ExpectAndReturn( UT_OD_RCC_1, RCC_REQUEST_OK );
    Nvic_Set_PeriphIrq_Inactive_ExpectAndReturn( UT_OD_IRQ_1, NVIC_REQUEST_OK );
    Nvic_Set_PeriphIrq_Prio_ExpectAndReturn( UT_OD_IRQ_1, UT_OD_IRQ_PRIO, NVIC_REQUEST_OK );
    Nvic_Set_PeriphIrq_Inactive_ExpectAndReturn( UT_OD_IRQ_1, NVIC_REQUEST_OK );

    UT_OD_ASSERT_ERR( OtfDec_Init( &config ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_1, &keyCrc ) );
}


/**
 * \brief   OtfDec_Init() in the nonsecure build with TrustZone enabled writes no register.
 *
 * \details The Flash mock reports TrustZone enabled, the engine is initialized without the callback,
 *          the enable register is preset. Then a region is configured and the state is read.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, the clock is activated, no NVIC call, the enable and clear registers are not written.
 * - OtfDec_Set_RegionConfig() returns OTFDEC_REQUEST_ERROR and writes no register of the region.
 * - OtfDec_Get_RegionState() works (the registers can be read).
 * - The test is ignored in the secure build.
 */
void Ut_OtfDec_Init_NonsecureTrustZone_NoWriteAccess( void )
{
    otfDec_Config_t       config       = UtOd_Get_Config( UT_OD_PERIPH_1 );
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_1 );
    otfDec_RegionState_t  regionState  = OTFDEC_REGION_LOCKED;

    UT_OD_REQUIRE_ENGINE();
    UT_OD_REQUIRE_NONSECURE();

    UtOd_Set_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS, UT_OD_FLAG_KEY );

    UtOd_Expect_Flash( FLASH_FUNCTION_ACTIVE );
    Rcc_Set_PeriphActive_ExpectAndReturn( UT_OD_RCC_1, RCC_REQUEST_OK );

    UT_OD_ASSERT_OK( OtfDec_Init( &config ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_FLAG_KEY, UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( 0u,                 UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_ICR_OFFS ) );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );
    UtOd_Assert_NoWrite( UT_OD_PERIPH_1, OTFDEC_REGION_1 );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionActive( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionInactive( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionLock( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );
    UT_OD_ASSERT_OK( OtfDec_Get_RegionState( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_DISABLED, regionState );
}


/**
 * \brief   OtfDec_Init() with the callback fails in the nonsecure build with TrustZone enabled.
 *
 * \details The Flash mock reports TrustZone enabled, the interrupt cannot be enabled by a nonsecure write.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR, the engine is deinitialized (the NVIC deactivation of the deinitialization).
 * - The test is ignored in the secure build.
 */
void Ut_OtfDec_Init_NonsecureTrustZone_Callback_ReturnsError( void )
{
    otfDec_Config_t config = UtOd_Get_IrqConfig( UT_OD_PERIPH_1 );

    UT_OD_REQUIRE_ENGINE();
    UT_OD_REQUIRE_NONSECURE();

    UtOd_Expect_Flash( FLASH_FUNCTION_ACTIVE );
    Rcc_Set_PeriphActive_ExpectAndReturn( UT_OD_RCC_1, RCC_REQUEST_OK );
    Nvic_Set_PeriphIrq_Inactive_ExpectAndReturn( UT_OD_IRQ_1, NVIC_REQUEST_OK );

    UT_OD_ASSERT_ERR( OtfDec_Init( &config ) );
    TEST_ASSERT_EQUAL_HEX32( 0u, UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS ) );
}

/* =============================== DEINIT =================================== */

/**
 * \brief   OtfDec_Deinit() disables the interrupt and the callback of an initialized engine.
 *
 * \details Initializes the engine with the callback, deinitializes it, then raises an error flag and
 *          calls the handler which was registered.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, the interrupt is deactivated, the enable register is zero, the clock is not
 *   touched (no RCC call), the callback is not called by the handler any more.
 * - The getters report the error (the engine is not initialized).
 */
void Ut_OtfDec_Deinit_Initialized_DisablesInterrupt( void )
{
    otfDec_Crc_t keyCrc;

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Irq( UT_OD_PERIPH_1 );

    Nvic_Set_PeriphIrq_Inactive_ExpectAndReturn( UT_OD_IRQ_1, NVIC_REQUEST_OK );
    UT_OD_ASSERT_OK( OtfDec_Deinit( UT_OD_PERIPH_1 ) );

    TEST_ASSERT_EQUAL_HEX32( 0u, UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_1, &keyCrc ) );

    UtOd_Set_Glb( UT_OD_PERIPH_1, UT_OD_ISR_OFFS, UT_OD_FLAG_ALL );
    utOtfDec_Isr();
    TEST_ASSERT_EQUAL_UINT32( 0u, utOtfDec_ErrorCnt );
}


/**
 * \brief   OtfDec_Deinit() of an engine which is not initialized touches no register.
 *
 * \details The enable register is preset, the engine is deinitialized without the initialization.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, the interrupt is deactivated, the registers are not written.
 */
void Ut_OtfDec_Deinit_NotInitialized_NoRegisterAccess( void )
{
    UT_OD_REQUIRE_ENGINE();

    UtOd_Set_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS, UT_OD_FLAG_ALL );

    Nvic_Set_PeriphIrq_Inactive_ExpectAndReturn( UT_OD_IRQ_1, NVIC_REQUEST_OK );
    UT_OD_ASSERT_OK( OtfDec_Deinit( UT_OD_PERIPH_1 ) );

    TEST_ASSERT_EQUAL_HEX32( UT_OD_FLAG_ALL, UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( 0u,                 UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_ICR_OFFS ) );
}


/**
 * \brief   OtfDec_Deinit() reports the error of the NVIC and an engine out of the list.
 *
 * \details The NVIC mock reports an error, then an engine out of the list is deinitialized.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR in both cases, the engine out of the list calls no mock.
 */
void Ut_OtfDec_Deinit_NvicFailsOrInvalidEngine_ReturnsError( void )
{
    UT_OD_REQUIRE_ENGINE();

    Nvic_Set_PeriphIrq_Inactive_ExpectAndReturn( UT_OD_IRQ_1, NVIC_REQUEST_ERROR );
    UT_OD_ASSERT_ERR( OtfDec_Deinit( UT_OD_PERIPH_1 ) );

    UT_OD_ASSERT_ERR( OtfDec_Deinit( OTFDEC_PERIPH_CNT ) );
}

/* ================================= TASK =================================== */

/**
 * \brief   OtfDec_Task() has no polled work.
 *
 * \details Initializes the engine and calls the task with an error flag pending.
 *
 * \par Expected results
 * - No register is written (the clear register stays), no callback is called.
 */
void Ut_OtfDec_Task_Called_DoesNothing( void )
{
    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Irq( UT_OD_PERIPH_1 );
    UtOd_Set_Glb( UT_OD_PERIPH_1, UT_OD_ICR_OFFS, UT_OD_PRESET );
    UtOd_Set_Glb( UT_OD_PERIPH_1, UT_OD_ISR_OFFS, UT_OD_FLAG_KEY );

    OtfDec_Task();

    TEST_ASSERT_EQUAL_HEX32( 0u, UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_ICR_OFFS ) );
    TEST_ASSERT_EQUAL_UINT32( 0u, utOtfDec_ErrorCnt );
}

/* ========================= REGION CONFIGURATION =========================== */

/**
 * \brief   OtfDec_Set_RegionConfig() writes the mode, the version, the key, the range and the nonce.
 *
 * \details Configures the region 1 with the sequential key (bytes 00 .. 0F), the HW model computes the key CRC.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, the default mode (10) and the version are in the configuration register.
 * - KEYR0 .. KEYR3 hold the words of the key (KEYR3 = the first four bytes), the key CRC is 0xCC.
 * - The start and end registers hold the range, the nonce registers hold the nonce (NONCER1 = first four bytes).
 * - The decryption stays disabled, the lock bits stay clear.
 */
void Ut_OtfDec_Set_RegionConfig_ValidRegion_WritesRegisters( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_1 );
    otfDec_Crc_t          keyCrc       = 0u;
    uint32_t              cfgr;

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Start_Model( 0u, 0u, 0u );

    UT_OD_ASSERT_OK( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );

    cfgr = UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS );

    TEST_ASSERT_EQUAL_HEX32( UT_OD_CFGR_MODE_DEFAULT,  ( cfgr & UT_OD_CFGR_MODE_MASK ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_VERSION,            ( cfgr >> UT_OD_CFGR_VERSION_POS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_KEYSEQ_CRC,         ( ( cfgr & UT_OD_CFGR_KEYCRC_MASK ) >> UT_OD_CFGR_KEYCRC_POS ) );
    TEST_ASSERT_EQUAL_HEX32( 0u,
                             ( cfgr & ( UT_OD_CFGR_REG_EN | UT_OD_CFGR_CONFIGLOCK | UT_OD_CFGR_KEYLOCK ) ) );

    TEST_ASSERT_EQUAL_HEX32( UT_OD_KEYSEQ_R0, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_KEYR0_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_KEYSEQ_R1,
                             UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_KEYR0_OFFS + UT_OD_WORD_BYTES ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_KEYSEQ_R2,
                             UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_KEYR3_OFFS - UT_OD_WORD_BYTES ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_KEYSEQ_R3, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_KEYR3_OFFS ) );

    TEST_ASSERT_EQUAL_HEX32( regionConfig.StartAddress & UT_OD_ADDR_MASK,
                             UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_START_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( regionConfig.EndAddress & UT_OD_ADDR_MASK,
                             UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_END_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_NONCE_HIGH, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_NONCER1_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_NONCE_LOW,  UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_NONCER0_OFFS ) );

    UT_OD_ASSERT_OK( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_1, &keyCrc ) );
    TEST_ASSERT_EQUAL_HEX8( UT_OD_KEYSEQ_CRC, keyCrc );
}


/**
 * \brief   OtfDec_Set_RegionConfig() writes the enhanced mode and the second key to the region 4.
 *
 * \details Configures the region 4 with the enhanced mode and the second key. The registers of the
 *          region 1 are preset and must not change.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, MODE is 11, the key CRC is 0x17, the key words are in the registers of the region 4.
 * - The registers of the region 1 are untouched.
 */
void Ut_OtfDec_Set_RegionConfig_EnhancedRegion4_WritesRegion4Only( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_4 );
    uint32_t              cfgr;

    UT_OD_REQUIRE_ENGINE();

    UtOd_Fill_KeyB( regionConfig.Key );
    regionConfig.Mode = OTFDEC_MODE_ENHANCED;

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Start_Model( 0u, 0u, 0u );

    UT_OD_ASSERT_OK( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_4, &regionConfig ) );

    cfgr = UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_4, UT_OD_CFGR_OFFS );

    TEST_ASSERT_EQUAL_HEX32( UT_OD_CFGR_MODE_ENHANCED, ( cfgr & UT_OD_CFGR_MODE_MASK ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_KEYB_CRC,           ( ( cfgr & UT_OD_CFGR_KEYCRC_MASK ) >> UT_OD_CFGR_KEYCRC_POS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_KEYB_R0, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_4, UT_OD_KEYR0_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_KEYB_R3, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_4, UT_OD_KEYR3_OFFS ) );

    UtOd_Assert_NoWrite( UT_OD_PERIPH_1, OTFDEC_REGION_1 );
}


/**
 * \brief   OtfDec_Set_RegionConfig() of the second engine writes the registers of the second engine.
 *
 * \details Configures the region 2 of OTFDEC2 (the window of OCTOSPI2).
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, the key CRC and the range are in the registers of OTFDEC2, OTFDEC1 is untouched.
 * - The test is ignored on the lines without OTFDEC2.
 */
void Ut_OtfDec_Set_RegionConfig_SecondEngine_WritesSecondEngine( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_2, OTFDEC_REGION_2 );

    UT_OD_REQUIRE_ENGINE_2();

    UtOd_Init_Default( UT_OD_PERIPH_2 );
    utOtfDec_ModelPeriph = UT_OD_PERIPH_2;
    UtOd_Start_Model( 0u, 0u, 0u );

    UT_OD_ASSERT_OK( OtfDec_Set_RegionConfig( UT_OD_PERIPH_2, OTFDEC_REGION_2, &regionConfig ) );

    TEST_ASSERT_EQUAL_HEX32( ( UT_OD_WINDOW_2 + UT_OD_REGION_SIZE ) & UT_OD_ADDR_MASK,
                             UtOd_Get_Reg( UT_OD_PERIPH_2, OTFDEC_REGION_2, UT_OD_START_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_KEYSEQ_R3, UtOd_Get_Reg( UT_OD_PERIPH_2, OTFDEC_REGION_2, UT_OD_KEYR3_OFFS ) );

    UtOd_Assert_NoWrite( UT_OD_PERIPH_1, OTFDEC_REGION_2 );
}


/**
 * \brief   OtfDec_Set_RegionConfig() refuses the calls before the initialization and invalid parameters.
 *
 * \details Calls the function before the initialization, with an engine and a region out of the lists and
 *          with OTFDEC_NULL_PTR.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR in every case, no register is written.
 */
void Ut_OtfDec_Set_RegionConfig_InvalidParameters_ReturnError( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_1 );

    UT_OD_REQUIRE_ENGINE();

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );

    UtOd_Init_Default( UT_OD_PERIPH_1 );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1, &regionConfig ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_CNT, &regionConfig ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, OTFDEC_NULL_PTR ) );

    UtOd_Assert_NoWrite( UT_OD_PERIPH_1, OTFDEC_REGION_1 );
}


/**
 * \brief   OtfDec_Set_RegionConfig() refuses a range or a mode which the hardware cannot use.
 *
 * \details Calls the function with: a start address which is not aligned to 4 KB, an end address which is not
 *          the last byte of a 4 KB block, the end below the start, the start below the window, the end above
 *          the window and a mode out of the list.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR in every case, no register of the region is written.
 */
void Ut_OtfDec_Set_RegionConfig_InvalidRangeOrMode_ReturnsError( void )
{
    const otfDec_Address_t       win    = UT_OD_WINDOW_1;
    const otfDec_Address_t       block  = UT_OD_BLOCK_SIZE;
    const otfDec_Address_t       winEnd = ( UT_OD_WINDOW_1 + ( UT_OD_WINDOW_SIZE - 1u ) );
    const utOtfDec_InvalidItem_t invalidLut[] =
    {
        { win + 1u,     win + ( block - 1u ), OTFDEC_MODE_DEFAULT },
        { win,          win + block,          OTFDEC_MODE_DEFAULT },
        { win + block,  win + ( block - 1u ), OTFDEC_MODE_DEFAULT },
        { win,          win,                  OTFDEC_MODE_DEFAULT },
        { win - block,  win + ( block - 1u ), OTFDEC_MODE_DEFAULT },
        { win,          winEnd + block,       OTFDEC_MODE_DEFAULT },
        { win,          win + ( block - 1u ), OTFDEC_MODE_CNT     },
    };

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );

    for( uint32_t idx = 0u; UT_OD_COUNT( invalidLut ) > idx; idx++ )
    {
        otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_1 );

        regionConfig.StartAddress = invalidLut[ idx ].StartAddress;
        regionConfig.EndAddress   = invalidLut[ idx ].EndAddress;
        regionConfig.Mode         = invalidLut[ idx ].Mode;

        UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );
        UtOd_Assert_NoWrite( UT_OD_PERIPH_1, OTFDEC_REGION_1 );
    }
}


/**
 * \brief   OtfDec_Set_RegionConfig() accepts the first and the last block of the window.
 *
 * \details Configures a region of one 4 KB block at the start of the window and a region of one block at
 *          the end of the window.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK in both cases.
 */
void Ut_OtfDec_Set_RegionConfig_WindowBounds_AreAccepted( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_1 );

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Start_Model( 0u, 0u, 0u );

    regionConfig.EndAddress = ( UT_OD_WINDOW_1 + ( UT_OD_BLOCK_SIZE - 1u ) );
    UT_OD_ASSERT_OK( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );

    regionConfig.EndAddress   = ( UT_OD_WINDOW_1 + ( UT_OD_WINDOW_SIZE - 1u ) );
    regionConfig.StartAddress = ( regionConfig.EndAddress - ( UT_OD_BLOCK_SIZE - 1u ) );
    UT_OD_ASSERT_OK( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_2, &regionConfig ) );
}


/**
 * \brief   OtfDec_Set_RegionConfig() refuses a range which overlaps an active region.
 *
 * \details The region 1 is active (preset), the region 2 gets a range which overlaps it (the same range, one
 *          block inside, one block at the start) and then a range which does not (the next block after the end
 *          of the region 1). A disabled region 3 with the same range as the region 2 does not block it.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR for the overlapping ranges and no register of the region 2 is written.
 * - OTFDEC_REQUEST_OK for the range which follows the region 1.
 */
void Ut_OtfDec_Set_RegionConfig_OverlapActiveRegion_ReturnsError( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_2 );
    const otfDec_Address_t start1      = UT_OD_WINDOW_1;
    const otfDec_Address_t end1        = ( UT_OD_WINDOW_1 + ( UT_OD_REGION_SIZE - 1u ) );

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Preset_Active( UT_OD_PERIPH_1, OTFDEC_REGION_1, start1, end1 );
    UtOd_Preset_Active( UT_OD_PERIPH_1, OTFDEC_REGION_3, start1, end1 );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_3, UT_OD_CFGR_OFFS, 0u );

    regionConfig.StartAddress = start1;
    regionConfig.EndAddress   = end1;
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_2, &regionConfig ) );

    regionConfig.StartAddress = ( end1 - ( UT_OD_BLOCK_SIZE - 1u ) );
    regionConfig.EndAddress   = ( end1 + UT_OD_REGION_SIZE );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_2, &regionConfig ) );

    regionConfig.StartAddress = ( start1 + UT_OD_BLOCK_SIZE );
    regionConfig.EndAddress   = ( start1 + ( UT_OD_BLOCK_SIZE + UT_OD_BLOCK_SIZE ) - 1u );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_2, &regionConfig ) );

    UtOd_Assert_NoWrite( UT_OD_PERIPH_1, OTFDEC_REGION_2 );

    UtOd_Start_Model( 0u, 0u, 0u );
    regionConfig.StartAddress = ( end1 + 1u );
    regionConfig.EndAddress   = ( end1 + UT_OD_REGION_SIZE );
    UT_OD_ASSERT_OK( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_2, &regionConfig ) );
}


/**
 * \brief   OtfDec_Set_RegionConfig() refuses an active region and a locked region.
 *
 * \details The region 1 is active (preset), the region 2 has the lock bits set (preset).
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR in both cases, no register is written.
 */
void Ut_OtfDec_Set_RegionConfig_ActiveOrLockedRegion_ReturnsError( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_1 );

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS, UT_OD_CFGR_REG_EN );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_2, UT_OD_CFGR_OFFS, UT_OD_CFGR_LOCKS );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );

    regionConfig.StartAddress = ( UT_OD_WINDOW_1 + UT_OD_REGION_SIZE );
    regionConfig.EndAddress   = ( UT_OD_WINDOW_1 + ( UT_OD_REGION_SIZE + UT_OD_REGION_SIZE ) - 1u );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_2, &regionConfig ) );

    TEST_ASSERT_EQUAL_HEX32( UT_OD_PRESET, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_2, UT_OD_KEYR3_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_PRESET, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_2, UT_OD_START_OFFS ) );
}


/**
 * \brief   OtfDec_Set_RegionConfig() reports the wrong key (key CRC mismatch).
 *
 * \details The HW model reports a key CRC which differs from the key (a wrong key was loaded).
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR, the range and the nonce are not written, the decryption stays disabled.
 */
void Ut_OtfDec_Set_RegionConfig_KeyCrcMismatch_ReturnsError( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_1 );

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Start_Model( 1u, 0u, 0u );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );

    TEST_ASSERT_EQUAL_HEX32( UT_OD_PRESET, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_START_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_PRESET, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_NONCER1_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( 0u, UtOd_Get_Enable( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );
}


/**
 * \brief   OtfDec_Set_RegionConfig() verifies the mode, the range and the nonce by read-back.
 *
 * \details The HW model clears, one test run after another, the mode bits, the start address register and
 *          the nonce register after every store.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR in each case, the register which does not stay written is reported.
 */
void Ut_OtfDec_Set_RegionConfig_ReadBackMismatch_ReturnsError( void )
{
    const uint32_t clearOffsetLut[] = { UT_OD_CFGR_OFFS,
                                        UT_OD_START_OFFS,
                                        UT_OD_END_OFFS,
                                        UT_OD_NONCER0_OFFS,
                                        UT_OD_NONCER1_OFFS };
    const uint32_t clearMaskLut[]   = { UT_OD_CFGR_MODE_MASK,
                                        UT_OD_ADDR_MASK,
                                        UT_OD_ADDR_MASK,
                                        UINT32_MAX,
                                        UINT32_MAX };
    const uint32_t region2Offset    = ( UT_OD_REGION_OFFS + UT_OD_REGION_STRIDE );

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );

    for( uint32_t idx = 0u; UT_OD_COUNT( clearOffsetLut ) > idx; idx++ )
    {
        otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_2 );

        UtOd_Start_Model( 0u, ( region2Offset + clearOffsetLut[ idx ] ), clearMaskLut[ idx ] );

        UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_2, &regionConfig ) );
    }
}

/* ============================ REGION ACTIVATION =========================== */

/**
 * \brief   OtfDec_Set_RegionActive() enables the decryption of a configured region.
 *
 * \details Configures the region 1 (the key is loaded, the key CRC is set by the HW model) and activates it.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, the enable bit is set, the configuration of the region stays, the region is ACTIVE.
 */
void Ut_OtfDec_Set_RegionActive_Configured_SetsEnable( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_1 );
    otfDec_RegionState_t  regionState  = OTFDEC_REGION_DISABLED;

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Start_Model( 0u, 0u, 0u );
    UT_OD_ASSERT_OK( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );

    UT_OD_ASSERT_OK( OtfDec_Set_RegionActive( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );

    TEST_ASSERT_EQUAL_HEX32( UT_OD_CFGR_REG_EN,
                             ( UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS ) & UT_OD_CFGR_REG_EN ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_CFGR_MODE_DEFAULT,
                             ( UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS ) &
                               UT_OD_CFGR_MODE_MASK ) );

    UT_OD_ASSERT_OK( OtfDec_Get_RegionState( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_ACTIVE, regionState );
}


/**
 * \brief   OtfDec_Set_RegionActive() refuses a region without key, a locked region and an overlap.
 *
 * \details Activates the region 1 without a key (key CRC zero), the region 2 with the lock bits (preset, key
 *          CRC set) and the region 3 which overlaps the active region 4 (preset).
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR in every case, the enable bit stays clear.
 */
void Ut_OtfDec_Set_RegionActive_NoKeyLockedOrOverlap_ReturnsError( void )
{
    const uint32_t keyCrcValue = ( UT_OD_KEYSEQ_CRC << UT_OD_CFGR_KEYCRC_POS );

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionActive( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );

    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_2, UT_OD_CFGR_OFFS, ( keyCrcValue | UT_OD_CFGR_LOCKS ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionActive( UT_OD_PERIPH_1, OTFDEC_REGION_2 ) );

    UtOd_Preset_Active( UT_OD_PERIPH_1,
                        OTFDEC_REGION_4,
                        UT_OD_WINDOW_1,
                        ( UT_OD_WINDOW_1 + ( UT_OD_REGION_SIZE - 1u ) ) );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_3, UT_OD_CFGR_OFFS, keyCrcValue );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_3, UT_OD_START_OFFS, UT_OD_WINDOW_1 );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_3, UT_OD_END_OFFS, ( UT_OD_WINDOW_1 + ( UT_OD_BLOCK_SIZE - 1u ) ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionActive( UT_OD_PERIPH_1, OTFDEC_REGION_3 ) );

    TEST_ASSERT_EQUAL_HEX32( 0u, UtOd_Get_Enable( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );
    TEST_ASSERT_EQUAL_HEX32( 0u, UtOd_Get_Enable( UT_OD_PERIPH_1, OTFDEC_REGION_3 ) );
}


/**
 * \brief   OtfDec_Set_RegionActive() refuses invalid parameters and reports a read-back mismatch.
 *
 * \details Calls the function before the initialization, with a region and an engine out of the lists, and
 *          with the HW model which clears the enable bit after every store.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR in every case.
 */
void Ut_OtfDec_Set_RegionActive_InvalidOrNotKept_ReturnsError( void )
{
    const uint32_t keyCrcValue = ( UT_OD_KEYSEQ_CRC << UT_OD_CFGR_KEYCRC_POS );

    UT_OD_REQUIRE_ENGINE();

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionActive( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );

    UtOd_Init_Default( UT_OD_PERIPH_1 );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionActive( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1 ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionActive( UT_OD_PERIPH_1, OTFDEC_REGION_CNT ) );

    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS, keyCrcValue );
    UtOd_Start_Model( 0u, ( UT_OD_REGION_OFFS + UT_OD_CFGR_OFFS ), UT_OD_CFGR_REG_EN );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionActive( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );
}


/**
 * \brief   OtfDec_Set_RegionInactive() disables the decryption of a region.
 *
 * \details The region 1 is active (preset), the region 2 is locked and active (preset).
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK for the region 1, the enable bit is clear, the other bits stay.
 * - OTFDEC_REQUEST_ERROR for the locked region 2 (the lock cannot be cleared), the enable bit stays set.
 * - OTFDEC_REQUEST_ERROR before the initialization and for invalid parameters.
 */
void Ut_OtfDec_Set_RegionInactive_ActiveRegion_ClearsEnable( void )
{
    const uint32_t keyCrcValue = ( UT_OD_KEYSEQ_CRC << UT_OD_CFGR_KEYCRC_POS );

    UT_OD_REQUIRE_ENGINE();

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionInactive( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS, ( keyCrcValue | UT_OD_CFGR_REG_EN ) );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_2, UT_OD_CFGR_OFFS, ( keyCrcValue | UT_OD_CFGR_ACTIVE_LOCKED ) );

    UT_OD_ASSERT_OK( OtfDec_Set_RegionInactive( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );
    TEST_ASSERT_EQUAL_HEX32( keyCrcValue, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS ) );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionInactive( UT_OD_PERIPH_1, OTFDEC_REGION_2 ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_CFGR_REG_EN,
                             ( UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_2, UT_OD_CFGR_OFFS ) & UT_OD_CFGR_REG_EN ) );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionInactive( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1 ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionInactive( UT_OD_PERIPH_1, OTFDEC_REGION_CNT ) );
}

/* ================================ STATE =================================== */

/**
 * \brief   OtfDec_Get_RegionState() reports disabled, active and locked regions.
 *
 * \details Reads the state of the region 1 (reset), the region 2 (enable bit), the region 3 (lock bits only) and
 *          the region 4 (enable and lock bits).
 *
 * \par Expected results
 * - DISABLED, ACTIVE, LOCKED, LOCKED.
 * - OTFDEC_NULL_PTR pointer, an invalid region and the call before the initialization return OTFDEC_REQUEST_ERROR.
 */
void Ut_OtfDec_Get_RegionState_Registers_ReturnState( void )
{
    otfDec_RegionState_t regionState = OTFDEC_REGION_ACTIVE;

    UT_OD_REQUIRE_ENGINE();

    UT_OD_ASSERT_ERR( OtfDec_Get_RegionState( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionState ) );

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_2, UT_OD_CFGR_OFFS, UT_OD_CFGR_REG_EN );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_3, UT_OD_CFGR_OFFS, UT_OD_CFGR_LOCKS );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_4, UT_OD_CFGR_OFFS, ( UT_OD_CFGR_REG_EN | UT_OD_CFGR_LOCKS ) );

    UT_OD_ASSERT_OK( OtfDec_Get_RegionState( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_DISABLED, regionState );
    UT_OD_ASSERT_OK( OtfDec_Get_RegionState( UT_OD_PERIPH_1, OTFDEC_REGION_2, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_ACTIVE, regionState );
    UT_OD_ASSERT_OK( OtfDec_Get_RegionState( UT_OD_PERIPH_1, OTFDEC_REGION_3, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_LOCKED, regionState );
    UT_OD_ASSERT_OK( OtfDec_Get_RegionState( UT_OD_PERIPH_1, OTFDEC_REGION_4, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_LOCKED, regionState );

    UT_OD_ASSERT_ERR( OtfDec_Get_RegionState( UT_OD_PERIPH_1, OTFDEC_REGION_1, OTFDEC_NULL_PTR ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_RegionState( UT_OD_PERIPH_1, OTFDEC_REGION_CNT, &regionState ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_RegionState( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1, &regionState ) );
}


/**
 * \brief   OtfDec_Get_KeyCrc() reads the key CRC of a region.
 *
 * \details Presets the key CRC of the region 2 in its configuration register.
 *
 * \par Expected results
 * - The CRC of the region 2 is returned, the CRC of the region 1 is zero.
 * - OTFDEC_NULL_PTR pointer, an invalid region and the call before the initialization return OTFDEC_REQUEST_ERROR.
 */
void Ut_OtfDec_Get_KeyCrc_Registers_ReturnCrc( void )
{
    otfDec_Crc_t keyCrc = UT_OD_KEYSEQ_CRC;

    UT_OD_REQUIRE_ENGINE();

    UT_OD_ASSERT_ERR( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_1, &keyCrc ) );

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_2, UT_OD_CFGR_OFFS, ( UT_OD_KEYB_CRC << UT_OD_CFGR_KEYCRC_POS ) );

    UT_OD_ASSERT_OK( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_1, &keyCrc ) );
    TEST_ASSERT_EQUAL_HEX8( 0u, keyCrc );
    UT_OD_ASSERT_OK( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_2, &keyCrc ) );
    TEST_ASSERT_EQUAL_HEX8( UT_OD_KEYB_CRC, keyCrc );

    UT_OD_ASSERT_ERR( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_1, OTFDEC_NULL_PTR ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_CNT, &keyCrc ) );
}


/**
 * \brief   The key CRC computed by the module matches the reference values.
 *
 * \details Configures the region 1 with the sequential key and the region 2 with the second key, the HW model
 *          computes the CRC with the reference code of the reference manual. The expected values are constants
 *          (0xCC, 0x17) calculated outside of the module.
 *
 * \par Expected results
 * - Both configurations succeed (the CRC of the module equals the CRC of the model) and the CRC values of
 *   the regions are the constants.
 */
void Ut_OtfDec_Set_RegionConfig_TwoKeys_CrcMatchesReference( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_1 );
    otfDec_Crc_t          keyCrc       = 0u;

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Start_Model( 0u, 0u, 0u );

    UT_OD_ASSERT_OK( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );
    UT_OD_ASSERT_OK( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_1, &keyCrc ) );
    TEST_ASSERT_EQUAL_HEX8( UT_OD_KEYSEQ_CRC, keyCrc );

    regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_2 );
    UtOd_Fill_KeyB( regionConfig.Key );
    UT_OD_ASSERT_OK( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_2, &regionConfig ) );
    UT_OD_ASSERT_OK( OtfDec_Get_KeyCrc( UT_OD_PERIPH_1, OTFDEC_REGION_2, &keyCrc ) );
    TEST_ASSERT_EQUAL_HEX8( UT_OD_KEYB_CRC, keyCrc );
}

/* ================================ LOCK ==================================== */

/**
 * \brief   OtfDec_Set_RegionLock() locks the configuration of a configured region.
 *
 * \details Configures and activates the region 1, locks it, then tries to change and disable it.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK, both lock bits are set (the model of the register does not set the key lock, the test
 *   presets it as the hardware does), the state is LOCKED, the lock state is CONFIG.
 * - The enable bit stays set, OtfDec_Set_RegionInactive() and OtfDec_Set_RegionConfig() return OTFDEC_REQUEST_ERROR.
 */
void Ut_OtfDec_Set_RegionLock_Configured_LocksConfiguration( void )
{
    otfDec_RegionConfig_t regionConfig = UtOd_Get_RegionCfg( UT_OD_PERIPH_1, OTFDEC_REGION_1 );
    otfDec_RegionState_t  regionState  = OTFDEC_REGION_DISABLED;
    otfDec_LockState_t    lockState    = OTFDEC_LOCK_NONE;
    uint32_t              cfgr;

    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Start_Model( 0u, 0u, 0u );
    UT_OD_ASSERT_OK( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );
    UT_OD_ASSERT_OK( OtfDec_Set_RegionActive( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );

    cfgr = UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS, ( cfgr | UT_OD_CFGR_KEYLOCK ) );
    UT_OD_ASSERT_OK( OtfDec_Set_RegionLock( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );

    TEST_ASSERT_EQUAL_HEX32( ( UT_OD_CFGR_REG_EN | UT_OD_CFGR_CONFIGLOCK | UT_OD_CFGR_KEYLOCK ),
                             ( UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS ) &
                               ( UT_OD_CFGR_REG_EN | UT_OD_CFGR_CONFIGLOCK | UT_OD_CFGR_KEYLOCK ) ) );

    UT_OD_ASSERT_OK( OtfDec_Get_RegionState( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_LOCKED, regionState );
    UT_OD_ASSERT_OK( OtfDec_Get_LockState( UT_OD_PERIPH_1, OTFDEC_REGION_1, &lockState ) );
    TEST_ASSERT_EQUAL( OTFDEC_LOCK_CONFIG, lockState );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionInactive( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionConfig( UT_OD_PERIPH_1, OTFDEC_REGION_1, &regionConfig ) );
}


/**
 * \brief   OtfDec_Set_RegionLock() refuses a region without key, invalid parameters and a lock which is not kept.
 *
 * \details Locks the region 1 without a key, with an invalid region and engine and before the initialization.
 *          Then locks the region 2 (key CRC preset) with the HW model which clears the lock bits.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_ERROR in every case, the lock bits of the region 1 stay clear.
 */
void Ut_OtfDec_Set_RegionLock_NoKeyInvalidOrNotKept_ReturnsError( void )
{
    UT_OD_REQUIRE_ENGINE();

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionLock( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );

    UtOd_Init_Default( UT_OD_PERIPH_1 );

    UT_OD_ASSERT_ERR( OtfDec_Set_RegionLock( UT_OD_PERIPH_1, OTFDEC_REGION_1 ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionLock( UT_OD_PERIPH_1, OTFDEC_REGION_CNT ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionLock( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1 ) );
    TEST_ASSERT_EQUAL_HEX32( 0u, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS ) );

    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_2, UT_OD_CFGR_OFFS, ( UT_OD_KEYSEQ_CRC << UT_OD_CFGR_KEYCRC_POS ) );
    UtOd_Start_Model( 0u,
                          ( UT_OD_REGION_OFFS + UT_OD_REGION_STRIDE + UT_OD_CFGR_OFFS ),
                          ( UT_OD_CFGR_CONFIGLOCK | UT_OD_CFGR_KEYLOCK ) );
    UT_OD_ASSERT_ERR( OtfDec_Set_RegionLock( UT_OD_PERIPH_1, OTFDEC_REGION_2 ) );
}


/**
 * \brief   OtfDec_Get_LockState() reports no lock, the key lock and the configuration lock.
 *
 * \details Reads the lock of the region 1 (reset), 2 (key lock), 3 (both lock bits).
 *
 * \par Expected results
 * - NONE, KEY, CONFIG.
 * - OTFDEC_NULL_PTR pointer, an invalid region and the call before the initialization return OTFDEC_REQUEST_ERROR.
 */
void Ut_OtfDec_Get_LockState_Registers_ReturnLock( void )
{
    otfDec_LockState_t lockState = OTFDEC_LOCK_CONFIG;

    UT_OD_REQUIRE_ENGINE();

    UT_OD_ASSERT_ERR( OtfDec_Get_LockState( UT_OD_PERIPH_1, OTFDEC_REGION_1, &lockState ) );

    UtOd_Init_Default( UT_OD_PERIPH_1 );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_2, UT_OD_CFGR_OFFS, UT_OD_CFGR_KEYLOCK );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_3, UT_OD_CFGR_OFFS, UT_OD_CFGR_LOCKS );

    UT_OD_ASSERT_OK( OtfDec_Get_LockState( UT_OD_PERIPH_1, OTFDEC_REGION_1, &lockState ) );
    TEST_ASSERT_EQUAL( OTFDEC_LOCK_NONE, lockState );
    UT_OD_ASSERT_OK( OtfDec_Get_LockState( UT_OD_PERIPH_1, OTFDEC_REGION_2, &lockState ) );
    TEST_ASSERT_EQUAL( OTFDEC_LOCK_KEY, lockState );
    UT_OD_ASSERT_OK( OtfDec_Get_LockState( UT_OD_PERIPH_1, OTFDEC_REGION_3, &lockState ) );
    TEST_ASSERT_EQUAL( OTFDEC_LOCK_CONFIG, lockState );

    UT_OD_ASSERT_ERR( OtfDec_Get_LockState( UT_OD_PERIPH_1, OTFDEC_REGION_1, OTFDEC_NULL_PTR ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_LockState( UT_OD_PERIPH_1, OTFDEC_REGION_CNT, &lockState ) );
}

/* ============================== INTERRUPTS ================================ */

/**
 * \brief   OtfDec_Set_IrqPriority() and OtfDec_Get_IrqPriority() use the NVIC priority of the engine.
 *
 * \details Sets and reads the priority of an initialized engine, then calls both functions before the
 *          initialization and the getter with OTFDEC_NULL_PTR. The NVIC mock reports an error once.
 *
 * \par Expected results
 * - OTFDEC_REQUEST_OK and the priority of the NVIC mock when the engine is initialized.
 * - OTFDEC_REQUEST_ERROR before the initialization (no NVIC call), for OTFDEC_NULL_PTR and for the error of the NVIC.
 */
void Ut_OtfDec_IrqPriority_SetGet_UseNvic( void )
{
    otfDec_IrqPrio_t irqPrio       = 0u;
    otfDec_IrqPrio_t irqPrioReturn = UT_OD_IRQ_PRIO;

    UT_OD_REQUIRE_ENGINE();

    UT_OD_ASSERT_ERR( OtfDec_Set_IrqPriority( UT_OD_PERIPH_1, UT_OD_IRQ_PRIO ) );
    UT_OD_ASSERT_ERR( OtfDec_Get_IrqPriority( UT_OD_PERIPH_1, &irqPrio ) );

    UtOd_Init_Default( UT_OD_PERIPH_1 );

    Nvic_Set_PeriphIrq_Prio_ExpectAndReturn( UT_OD_IRQ_1, UT_OD_IRQ_PRIO, NVIC_REQUEST_OK );
    UT_OD_ASSERT_OK( OtfDec_Set_IrqPriority( UT_OD_PERIPH_1, UT_OD_IRQ_PRIO ) );

    Nvic_Set_PeriphIrq_Prio_ExpectAndReturn( UT_OD_IRQ_1, UT_OD_IRQ_PRIO, NVIC_REQUEST_ERROR );
    UT_OD_ASSERT_ERR( OtfDec_Set_IrqPriority( UT_OD_PERIPH_1, UT_OD_IRQ_PRIO ) );

    Nvic_Get_PeriphIrq_Prio_ExpectAndReturn( UT_OD_IRQ_1, OTFDEC_NULL_PTR, NVIC_REQUEST_OK );
    Nvic_Get_PeriphIrq_Prio_IgnoreArg_irqPrio();
    Nvic_Get_PeriphIrq_Prio_ReturnThruPtr_irqPrio( &irqPrioReturn );
    UT_OD_ASSERT_OK( OtfDec_Get_IrqPriority( UT_OD_PERIPH_1, &irqPrio ) );
    TEST_ASSERT_EQUAL_UINT32( UT_OD_IRQ_PRIO, irqPrio );

    Nvic_Get_PeriphIrq_Prio_ExpectAndReturn( UT_OD_IRQ_1, OTFDEC_NULL_PTR, NVIC_REQUEST_ERROR );
    Nvic_Get_PeriphIrq_Prio_IgnoreArg_irqPrio();
    UT_OD_ASSERT_ERR( OtfDec_Get_IrqPriority( UT_OD_PERIPH_1, &irqPrio ) );

    UT_OD_ASSERT_ERR( OtfDec_Get_IrqPriority( UT_OD_PERIPH_1, OTFDEC_NULL_PTR ) );
}


/**
 * \brief   The interrupt handler reports the error flags to the callback and clears them.
 *
 * \details Initializes the engine with the callback, raises the key error and the security error flags and
 *          calls the handler which the module registered, then calls it again without a flag.
 *
 * \par Expected results
 * - The callback is called once with the engine and the mask of the flags, the clear register holds the flags.
 * - Without a flag the callback is not called.
 */
void Ut_OtfDec_IsrHandler_ErrorFlags_CallsCallback( void )
{
    UT_OD_REQUIRE_ENGINE();

    UtOd_Init_Irq( UT_OD_PERIPH_1 );

    UtOd_Set_Glb( UT_OD_PERIPH_1, UT_OD_ISR_OFFS, ( UT_OD_FLAG_KEY | UT_OD_FLAG_SECURITY ) );
    utOtfDec_Isr();

    TEST_ASSERT_EQUAL_UINT32( 1u, utOtfDec_ErrorCnt );
    TEST_ASSERT_EQUAL( UT_OD_PERIPH_1, utOtfDec_LastPeriph );
    TEST_ASSERT_EQUAL_HEX32( ( UT_OD_FLAG_KEY | UT_OD_FLAG_SECURITY ), (uint32_t)utOtfDec_LastError );
    TEST_ASSERT_EQUAL_HEX32( ( UT_OD_FLAG_KEY | UT_OD_FLAG_SECURITY ), UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_ICR_OFFS ) );

    UtOd_Set_Glb( UT_OD_PERIPH_1, UT_OD_ISR_OFFS, 0u );
    utOtfDec_Isr();

    TEST_ASSERT_EQUAL_UINT32( 1u, utOtfDec_ErrorCnt );
}


/**
 * \brief   The interrupt handler of the second engine reports the engine to the callback.
 *
 * \details Initializes OTFDEC2 with the callback, raises the execute-only flag of OTFDEC2 and calls the handler.
 *
 * \par Expected results
 * - The callback is called with OTFDEC_PERIPH_2 and the execute-only error.
 * - The test is ignored on the lines without OTFDEC2.
 */
void Ut_OtfDec_IsrHandler_SecondEngine_ReportsEngine( void )
{
    UT_OD_REQUIRE_ENGINE_2();

    UtOd_Init_Irq( UT_OD_PERIPH_2 );

    UtOd_Set_Glb( UT_OD_PERIPH_2, UT_OD_ISR_OFFS, UT_OD_FLAG_EXECUTE_ONLY );
    utOtfDec_Isr();

    TEST_ASSERT_EQUAL_UINT32( 1u, utOtfDec_ErrorCnt );
    TEST_ASSERT_EQUAL( UT_OD_PERIPH_2, utOtfDec_LastPeriph );
    TEST_ASSERT_EQUAL( OTFDEC_ERROR_EXECUTE_ONLY, utOtfDec_LastError );
}

/* ============================ REGISTER ACCESS ============================= */

/**
 * \brief   The register accessors refuse an engine, a region or a register out of the lists.
 *
 * \details Calls the accessors with the identifiers out of the lists, the registers are preset.
 *
 * \par Expected results
 * - The getters return zero, the setters write nothing, the register values of the valid engine stay.
 */
void Ut_OtfDec_RegAccessors_InvalidIds_NoAccess( void )
{
    UT_OD_REQUIRE_ENGINE();

#if defined(OTFDEC1)

    UtOd_Set_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS, UT_OD_FLAG_ALL );
    UtOd_Set_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS, UT_OD_CFGR_KEYLOCK );

    OtfDec_Set_RegVal( OTFDEC_PERIPH_CNT, OTFDEC_REG_IER, UINT32_MAX, 0u );
    OtfDec_Set_RegVal( UT_OD_PERIPH_1, OTFDEC_REG_CNT, UINT32_MAX, 0u );
    OtfDec_Write_RegVal( UT_OD_PERIPH_1, OTFDEC_REG_CNT, 0u );
    OtfDec_Set_RegionRegVal( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1, OTFDEC_REGION_REG_CFGR, UINT32_MAX, 0u );
    OtfDec_Set_RegionRegVal( UT_OD_PERIPH_1, OTFDEC_REGION_CNT, OTFDEC_REGION_REG_CFGR, UINT32_MAX, 0u );
    OtfDec_Write_RegionRegVal( UT_OD_PERIPH_1, OTFDEC_REGION_1, OTFDEC_REGION_REG_CNT, 0u );

    TEST_ASSERT_EQUAL_HEX32( 0u, OtfDec_Get_RegVal( OTFDEC_PERIPH_CNT, OTFDEC_REG_IER, UINT32_MAX ) );
    TEST_ASSERT_EQUAL_HEX32( 0u, OtfDec_Get_RegVal( UT_OD_PERIPH_1, OTFDEC_REG_CNT, UINT32_MAX ) );
    TEST_ASSERT_EQUAL_HEX32( 0u,
                             OtfDec_Get_RegionRegVal( OTFDEC_PERIPH_CNT,
                                                      OTFDEC_REGION_1,
                                                      OTFDEC_REGION_REG_CFGR,
                                                      UINT32_MAX ) );
    TEST_ASSERT_EQUAL_HEX32( 0u,
                             OtfDec_Get_RegionRegVal( UT_OD_PERIPH_1,
                                                      OTFDEC_REGION_CNT,
                                                      OTFDEC_REGION_REG_CFGR,
                                                      UINT32_MAX ) );
    TEST_ASSERT_EQUAL_HEX32( 0u,
                             OtfDec_Get_RegionRegVal( UT_OD_PERIPH_1,
                                                      OTFDEC_REGION_1,
                                                      OTFDEC_REGION_REG_CNT,
                                                      UINT32_MAX ) );

    TEST_ASSERT_EQUAL_HEX32( UT_OD_FLAG_ALL, UtOd_Get_Glb( UT_OD_PERIPH_1, UT_OD_IER_OFFS ) );
    TEST_ASSERT_EQUAL_HEX32( UT_OD_CFGR_KEYLOCK, UtOd_Get_Reg( UT_OD_PERIPH_1, OTFDEC_REGION_1, UT_OD_CFGR_OFFS ) );

    UT_OD_ASSERT_ERR( OtfDec_Reg_Set_IrqMask( OTFDEC_PERIPH_CNT, 0u ) );
    UT_OD_ASSERT_ERR( OtfDec_Reg_Set_IrqMask( UT_OD_PERIPH_1, ~(otfDec_ErrorMask_t)OTFDEC_ERROR_ALL ) );
    UT_OD_ASSERT_ERR( OtfDec_Reg_Set_RegionMode( UT_OD_PERIPH_1, OTFDEC_REGION_CNT, OTFDEC_MODE_DEFAULT, 0u ) );
    UT_OD_ASSERT_ERR( OtfDec_Reg_Set_RegionRange( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1, 0u, 0u ) );
    UT_OD_ASSERT_ERR( OtfDec_Reg_Set_RegionNonce( UT_OD_PERIPH_1, OTFDEC_REGION_CNT, 0u, 0u ) );
    UT_OD_ASSERT_ERR( OtfDec_Reg_Set_RegionEnable( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1, OTFDEC_FUNCTION_ACTIVE ) );
    UT_OD_ASSERT_ERR( OtfDec_Reg_Set_ConfigLock( UT_OD_PERIPH_1, OTFDEC_REGION_CNT ) );
    TEST_ASSERT_EQUAL_UINT32( OTFDEC_LOCK_NONE, OtfDec_Reg_Get_LockState( OTFDEC_PERIPH_CNT, OTFDEC_REGION_1 ) );
    OtfDec_Reg_Write_Key( UT_OD_PERIPH_1, OTFDEC_REGION_1, OTFDEC_NULL_PTR );
#endif
}

/* ============================ HELPER FUNCTIONS ============================ */

/**
 * \brief Records the interrupt handler registered by the module.
 *
 * \param irqId      [in]: Interrupt
 * \param irqHandler [in]: Handler
 * \param callCnt    [in]: Call counter of CMock
 *
 * \return Always \ref NVIC_REQUEST_OK
 */
static nvic_RequestState_t UtOd_NvicSetHandlerStub( nvic_PeriphIrqList_t irqId,
                                                       const nvic_IsrCallback_t irqHandler,
                                                       int callCnt )
{
    (void)callCnt;

    utOtfDec_Isr    = irqHandler;
    utOtfDec_IsrIrq = irqId;

    return ( NVIC_REQUEST_OK );
}


/**
 * \brief Error callback of the module, records the call.
 *
 * \param periphId  [in]: Engine
 * \param errorMask [in]: Errors
 */
static void UtOd_ErrorCallback( otfDec_PeriphId_t periphId,
                                    otfDec_Error_t errorMask )
{
    utOtfDec_ErrorCnt++;
    utOtfDec_LastPeriph = periphId;
    utOtfDec_LastError  = errorMask;
}


/**
 * \brief Returns the address of a register of the engine (the registers of the device header are not used on
 *        purpose: the addresses are those of the reference manual).
 *
 * \param periphId [in]: Engine
 * \param offset   [in]: Offset of the register from the base address of the engine
 *
 * \return Address of the register, OTFDEC_NULL_PTR when the line has no such engine.
 */
static volatile uint32_t * UtOd_Get_GlobalAddr( otfDec_PeriphId_t periphId,
                                                    uint32_t offset )
{
    volatile uint32_t * retAddr = OTFDEC_NULL_PTR;

    if( UT_OD_PERIPH_1 == periphId )
    {
        retAddr = (volatile uint32_t *)(uintptr_t)( UT_OD_BASE_1 + offset );
    }
    else if( UT_OD_PERIPH_2 == periphId )
    {
        retAddr = (volatile uint32_t *)(uintptr_t)( UT_OD_BASE_2 + offset );
    }
    else
    {
        retAddr = OTFDEC_NULL_PTR;
    }

    return ( retAddr );
}


/**
 * \brief Returns the address of a register of a region.
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region
 * \param offset   [in]: Offset of the register from the base address of the region
 *
 * \return Address of the register.
 */
static volatile uint32_t * UtOd_Get_RegionAddr( otfDec_PeriphId_t periphId,
                                                    otfDec_RegionId_t regionId,
                                                    uint32_t offset )
{
    const uint32_t regionOffset = ( UT_OD_REGION_OFFS + ( UT_OD_REGION_STRIDE * (uint32_t)regionId ) );

    return ( UtOd_Get_GlobalAddr( periphId, ( regionOffset + offset ) ) );
}


/** \brief Reads a register of the engine. */
static uint32_t UtOd_Get_Glb( otfDec_PeriphId_t periphId,
                                     uint32_t offset )
{
    return ( *UtOd_Get_GlobalAddr( periphId, offset ) );
}


/** \brief Reads a register of a region. */
static uint32_t UtOd_Get_Reg( otfDec_PeriphId_t periphId,
                                     otfDec_RegionId_t regionId,
                                     uint32_t offset )
{
    return ( *UtOd_Get_RegionAddr( periphId, regionId, offset ) );
}


/** \brief Reads the enable bit of a region (the other bits of the configuration register are masked). */
static uint32_t UtOd_Get_Enable( otfDec_PeriphId_t periphId,
                                 otfDec_RegionId_t regionId )
{
    return ( UtOd_Get_Reg( periphId, regionId, UT_OD_CFGR_OFFS ) & UT_OD_CFGR_REG_EN );
}


/** \brief Presets a register of the engine. */
static void UtOd_Set_Glb( otfDec_PeriphId_t periphId,
                                 uint32_t offset,
                                 uint32_t value )
{
    *UtOd_Get_GlobalAddr( periphId, offset ) = value;
}


/** \brief Presets a register of a region. */
static void UtOd_Set_Reg( otfDec_PeriphId_t periphId,
                                 otfDec_RegionId_t regionId,
                                 uint32_t offset,
                                 uint32_t value )
{
    *UtOd_Get_RegionAddr( periphId, regionId, offset ) = value;
}


/** \brief Presets an active region with a key and a range as a bootloader would leave it. */
static void UtOd_Preset_Active( otfDec_PeriphId_t periphId,
                                    otfDec_RegionId_t regionId,
                                    otfDec_Address_t startAddress,
                                    otfDec_Address_t endAddress )
{
    const uint32_t keyCrcValue = ( UT_OD_KEYSEQ_CRC << UT_OD_CFGR_KEYCRC_POS );

    UtOd_Set_Reg( periphId, regionId, UT_OD_CFGR_OFFS, ( keyCrcValue | UT_OD_CFGR_REG_EN ) );
    UtOd_Set_Reg( periphId, regionId, UT_OD_START_OFFS, ( startAddress & UT_OD_ADDR_MASK ) );
    UtOd_Set_Reg( periphId, regionId, UT_OD_END_OFFS, ( endAddress & UT_OD_ADDR_MASK ) );
}


/** \brief Returns the configuration of the engine without the callback. */
static otfDec_Config_t UtOd_Get_Config( otfDec_PeriphId_t periphId )
{
    otfDec_Config_t config;

    config.PeriphId    = periphId;
    config.ErrorIsr    = OTFDEC_NULL_PTR;
    config.IrqPriority = UT_OD_IRQ_PRIO;

    return ( config );
}


/** \brief Returns the configuration of the engine with the callback. */
static otfDec_Config_t UtOd_Get_IrqConfig( otfDec_PeriphId_t periphId )
{
    otfDec_Config_t config = UtOd_Get_Config( periphId );

    config.ErrorIsr = UtOd_ErrorCallback;

    return ( config );
}


/** \brief Returns a valid description of a region: the sequential key, the nonce 01 .. 08, a 64 KB range. */
static otfDec_RegionConfig_t UtOd_Get_RegionCfg( otfDec_PeriphId_t periphId,
                                                         otfDec_RegionId_t regionId )
{
    otfDec_RegionConfig_t regionConfig;
    otfDec_Address_t      windowStart = UT_OD_WINDOW_1;

    if( UT_OD_PERIPH_2 == periphId )
    {
        windowStart = UT_OD_WINDOW_2;
    }
    else
    {
        windowStart = UT_OD_WINDOW_1;
    }

    regionConfig.StartAddress = ( windowStart + ( UT_OD_REGION_SIZE * (uint32_t)regionId ) );
    regionConfig.EndAddress   = ( regionConfig.StartAddress + ( UT_OD_REGION_SIZE - 1u ) );
    regionConfig.Version      = UT_OD_VERSION;
    regionConfig.Mode         = OTFDEC_MODE_DEFAULT;

    UtOd_Fill_KeySeq( regionConfig.Key );

    for( uint32_t idx = 0u; OTFDEC_NONCE_SIZE > idx; idx++ )
    {
        regionConfig.Nonce[ idx ] = (uint8_t)( UT_OD_NONCE_FIRST + idx );
    }

    return ( regionConfig );
}


/** \brief Fills the key with the bytes 00 01 .. 0F. */
static void UtOd_Fill_KeySeq( uint8_t * const key )
{
    for( uint32_t idx = 0u; OTFDEC_KEY_SIZE > idx; idx++ )
    {
        key[ idx ] = (uint8_t)idx;
    }
}


/** \brief Fills the key with the second key (KEYR3 = first four bytes). */
static void UtOd_Fill_KeyB( uint8_t * const key )
{
    const uint32_t keyWords[ UT_OD_KEY_WORDS ] = { UT_OD_KEYB_R3, UT_OD_KEYB_R2, UT_OD_KEYB_R1, UT_OD_KEYB_R0 };

    for( uint32_t wordIdx = 0u; UT_OD_KEY_WORDS > wordIdx; wordIdx++ )
    {
        for( uint32_t byteIdx = 0u; UT_OD_WORD_BYTES > byteIdx; byteIdx++ )
        {
            const uint32_t shift = ( UT_OD_BYTE_BITS * ( ( UT_OD_WORD_BYTES - 1u ) - byteIdx ) );

            key[ ( wordIdx * UT_OD_WORD_BYTES ) + byteIdx ] = (uint8_t)( keyWords[ wordIdx ] >> shift );
        }
    }
}


/**
 * \brief Expects the Flash call of the start of \ref OtfDec_Init (nonsecure build only).
 *
 * \param tzState [in]: TrustZone state reported by the Flash mock.
 */
static void UtOd_Expect_Flash( flash_FunctionState_t tzState )
{
    if( 0u != UT_OD_FLASH_CALLS )
    {
        utOtfDec_TzState.TzState = tzState;

        Flash_Get_TrustZoneState_ExpectAndReturn( OTFDEC_NULL_PTR, FLASH_REQUEST_OK );
        Flash_Get_TrustZoneState_IgnoreArg_state();
        Flash_Get_TrustZoneState_ReturnThruPtr_state( &utOtfDec_TzState );
    }
    else
    {
        /* Secure build: the Flash module is not asked */
    }
}


/**
 * \brief Expects the calls of \ref OtfDec_Init of the engine with the TrustZone disabled.
 *
 * \param periphId [in]: Engine
 * \param irqState [in]: Active when the callback is configured (the priority and the activation follow)
 */
static void UtOd_Expect_Init( otfDec_PeriphId_t periphId,
                                  otfDec_FunctionState_t irqState )
{
    rcc_PeriphId_t       rccId = UT_OD_RCC_1;
    nvic_PeriphIrqList_t irqId = UT_OD_IRQ_1;

    if( UT_OD_PERIPH_2 == periphId )
    {
        rccId = UT_OD_RCC_2;
        irqId = UT_OD_IRQ_2;
    }
    else
    {
        /* The clock and the interrupt of the first engine */
    }

    UtOd_Expect_Flash( FLASH_FUNCTION_INACTIVE );
    Rcc_Set_PeriphActive_ExpectAndReturn( rccId, RCC_REQUEST_OK );
    Nvic_Set_PeriphIrq_Inactive_ExpectAndReturn( irqId, NVIC_REQUEST_OK );

    if( OTFDEC_FUNCTION_ACTIVE == irqState )
    {
        Nvic_Set_PeriphIrq_Prio_ExpectAndReturn( irqId, UT_OD_IRQ_PRIO, NVIC_REQUEST_OK );
        Nvic_Set_PeriphIrq_Active_ExpectAndReturn( irqId, NVIC_REQUEST_OK );
    }
    else
    {
        /* Interrupt is not used */
    }
}


/** \brief Initializes the engine without the callback. */
static void UtOd_Init_Default( otfDec_PeriphId_t periphId )
{
    otfDec_Config_t config = UtOd_Get_Config( periphId );

    UtOd_Expect_Init( periphId, OTFDEC_FUNCTION_INACTIVE );

    UT_OD_ASSERT_OK( OtfDec_Init( &config ) );
}


/** \brief Initializes the engine with the callback. */
static void UtOd_Init_Irq( otfDec_PeriphId_t periphId )
{
    otfDec_Config_t config = UtOd_Get_IrqConfig( periphId );

    UtOd_Expect_Init( periphId, OTFDEC_FUNCTION_ACTIVE );

    UT_OD_ASSERT_OK( OtfDec_Init( &config ) );
}


/**
 * \brief Reference algorithm of the key CRC (the code of the reference manual).
 *
 * \param keyWords [in]: The words written to KEYR0 - KEYR3
 *
 * \return The key CRC
 */
static uint32_t UtOd_Calc_RefCrc( const uint32_t * const keyWords )
{
    const uint32_t keyStrobe[ UT_OD_KEY_WORDS ] = { UT_OD_CRC_STROBE_0,
                                                        UT_OD_CRC_STROBE_1,
                                                        UT_OD_CRC_STROBE_2,
                                                        UT_OD_CRC_STROBE_3 };
    uint32_t crc = 0u;

    for( uint32_t wordIdx = 0u; UT_OD_KEY_WORDS > wordIdx; wordIdx++ )
    {
        uint32_t keyVal = keyWords[ wordIdx ];

        if( 0u == wordIdx )
        {
            keyVal ^= keyStrobe[ 0u ];
        }
        else
        {
            keyVal ^= ( ( keyStrobe[ wordIdx ] << UT_OD_CRC_HIGH_SHIFT ) | ( crc << UT_OD_CRC_MID_SHIFT ) |
                        ( keyStrobe[ wordIdx ] << UT_OD_CRC_LOW_SHIFT  ) | crc );
        }

        crc = 0u;

        for( uint32_t bitIdx = 0u; UT_OD_WORD_BITS > bitIdx; bitIdx++ )
        {
            const uint32_t keyBit = ( keyVal >> ( ( UT_OD_WORD_BITS - 1u ) - bitIdx ) );
            const uint32_t feedback = ( ( ( crc >> UT_OD_CRC_MSB_SHIFT ) ^ keyBit ) & 1u );

            crc <<= 1u;
            crc  &= UINT8_MAX;

            if( 0u != feedback )
            {
                crc ^= UT_OD_CRC_POLY;
            }
            else
            {
                /* No feedback */
            }
        }

        crc ^= UT_OD_CRC_XOR;
    }

    return ( crc );
}


/**
 * \brief HW model of the engine: the key CRC of the regions and the bits which do not stay written.
 *
 * Runs after every store of the code under test. When the key register KEYR3 of a region of the engine is not
 * zero, the key CRC of the region is set from the key registers (changed by the configured value to create
 * a key which does not match). The configured bits of the configured register are cleared (a value which the
 * hardware does not keep).
 */
static void UtOd_HwModel( void )
{
    for( uint32_t regionIdx = 0u; OTFDEC_REGION_CNT > regionIdx; regionIdx++ )
    {
        const otfDec_RegionId_t regionId = (otfDec_RegionId_t)regionIdx;
        volatile uint32_t * const cfgrAddr = UtOd_Get_RegionAddr( utOtfDec_ModelPeriph, regionId, UT_OD_CFGR_OFFS );
        const uint32_t keyWords[ UT_OD_KEY_WORDS ] =
        {
            *UtOd_Get_RegionAddr( utOtfDec_ModelPeriph, regionId, UT_OD_KEYR0_OFFS ),
            *UtOd_Get_RegionAddr( utOtfDec_ModelPeriph, regionId, UT_OD_KEYR0_OFFS + UT_OD_WORD_BYTES ),
            *UtOd_Get_RegionAddr( utOtfDec_ModelPeriph, regionId, UT_OD_KEYR3_OFFS - UT_OD_WORD_BYTES ),
            *UtOd_Get_RegionAddr( utOtfDec_ModelPeriph, regionId, UT_OD_KEYR3_OFFS ),
        };

        if( 0u != keyWords[ UT_OD_KEY_WORDS - 1u ] )
        {
            const uint32_t refCrc  = UtOd_Calc_RefCrc( keyWords );
            const uint32_t crcBits = ( ( refCrc ^ utOtfDec_ModelCrcXor ) << UT_OD_CFGR_KEYCRC_POS );

            (void)__atomic_and_fetch( cfgrAddr, ~UT_OD_CFGR_KEYCRC_MASK, __ATOMIC_SEQ_CST );
            (void)__atomic_or_fetch( cfgrAddr, ( crcBits & UT_OD_CFGR_KEYCRC_MASK ), __ATOMIC_SEQ_CST );
        }
        else
        {
            /* No key is loaded in the region */
        }
    }

    if( 0u != utOtfDec_ModelClearMask )
    {
        (void)__atomic_and_fetch( UtOd_Get_GlobalAddr( utOtfDec_ModelPeriph, utOtfDec_ModelClearOffset ),
                                  ~utOtfDec_ModelClearMask,
                                  __ATOMIC_SEQ_CST );
    }
    else
    {
        /* No register is cleared */
    }
}


/**
 * \brief Starts the HW model.
 *
 * \param crcXor      [in]: Value XORed to the key CRC of the model (zero - the correct CRC)
 * \param clearOffset [in]: Offset (from the base address of the engine) of the register whose bits are cleared
 * \param clearMask   [in]: Bits cleared after every store, zero - no register is cleared
 */
static void UtOd_Start_Model( uint32_t crcXor,
                                  uint32_t clearOffset,
                                  uint32_t clearMask )
{
    utOtfDec_ModelCrcXor      = crcXor;
    utOtfDec_ModelClearOffset = clearOffset;
    utOtfDec_ModelClearMask   = clearMask;

    const regMem_ModelMode_t modelMode = RegMem_Get_ModelMode();

    /* The model is activated once, a later call only changes its behaviour */
    if( REGMEM_MODEL_MODE_NONE == modelMode )
    {
        TEST_ASSERT_EQUAL( REGMEM_REQUEST_OK, RegMem_Set_ModelActive( UtOd_HwModel ) );
    }
    else
    {
        /* The model is active */
    }
}


/**
 * \brief Checks that no register of the region was written (all registers are zero as after the reset).
 *
 * \param periphId [in]: Engine
 * \param regionId [in]: Region
 */
static void UtOd_Assert_NoWrite( otfDec_PeriphId_t periphId,
                                     otfDec_RegionId_t regionId )
{
    for( uint32_t offset = UT_OD_CFGR_OFFS; UT_OD_KEYR3_OFFS >= offset; offset += UT_OD_WORD_BYTES )
    {
        TEST_ASSERT_EQUAL_HEX32( UT_OD_PRESET, UtOd_Get_Reg( periphId, regionId, offset ) );
    }
}
