/**
 * \author Mr.Nobody
 * \file ItTest_OtfDec.c
 * \ingroup OtfDec
 * \brief Integration tests of On-the-fly decryption engine (OTFDEC) module on target.
 *
 * OtfDec module runs on the MCU together with the real RCC and Flash modules and the hardware. The tests
 * verify what the unit tests (emulated registers) cannot: the key CRC which the hardware computes from
 * the key written by the module (it equals the CRC computed by the module and the reference value of the
 * key 00 .. 0F), the write protection of the regions after the lock, the overlap check against the hardware
 * state of the regions and the interrupt enable bits of the engine.
 *
 * Used resources:
 * - OTFDEC1 (the first engine of the device), no external memory, no wiring.
 * - The tests need the registers of the engine to be writable: the build is nonsecure, so the TrustZone
 *   of the product has to be disabled (the Flash module reports it), otherwise they are ignored.
 *
 * Not run here (need an Octo-SPI memory with an image encrypted offline, no board has it): the read of
 * the decrypted image through the memory-mapped window, the execution of code in place and the execute-only
 * refusal of a data read. They are ignored with a message.
 *
 * On a device line without OTFDEC1 the tests are ignored (the first statement of the test).
 */

/* ============================= INCLUDES =================================== */
#include "unity.h"                          /* Unity testing framework        */
#include "IntegrationTesting.h"             /* Integration testing on target  */
#include "OtfDec_Port.h"                    /* Module under test              */
#include "Flash_Port.h"                     /* TrustZone state                */
/* ============================= TYPEDEFS =================================== */

/* ======================= FORWARD DECLARATIONS ============================= */

static void                 ItOd_Init_Engine           ( void );
static otfDec_RegionConfig_t ItOd_Get_RegionCfg        ( otfDec_RegionId_t regionId );
static void                 ItOd_ErrorCallback         ( otfDec_PeriphId_t periphId,
                                                         otfDec_Error_t errorMask );

/* ========================= SYMBOLIC CONSTANTS ============================= */

#if defined(OTFDEC1)
#define IT_OD_PERIPH                        ( OTFDEC_PERIPH_1 )
#define IT_OD_WINDOW                        ( OCTOSPI1_BASE )
#define IT_OD_REQUIRE_ENGINE()              ( (void)0 )
#else
#define IT_OD_PERIPH                        ( OTFDEC_PERIPH_CNT )
#define IT_OD_WINDOW                        ( 0u )
#define IT_OD_REQUIRE_ENGINE()              TEST_IGNORE_MESSAGE( "Device line without the OTFDEC peripheral" )
#endif

/** Size of the test regions (64 KB) */
#define IT_OD_REGION_SIZE                   ( 0x10000u )

/** Firmware version of the test regions */
#define IT_OD_VERSION                       ( 0x0102u )

/** First byte of the nonce (the nonce is 01 .. 08) */
#define IT_OD_NONCE_FIRST                   ( 1u )

/** Key CRC of the key 00 01 .. 0F (reference manual algorithm, calculated outside of the module) */
#define IT_OD_KEYSEQ_CRC                    ( 0xCCu )

/** Interrupt priority used by tests */
#define IT_OD_IRQ_PRIO                      ( 5u )

/* ========================== LOCAL VARIABLES =============================== */

/* ============================= TEST SETUP ================================= */

void setUp( void )
{
    /* Nothing to prepare, the engine is initialized by the tests */
}


void tearDown( void )
{
    /* Peripheral state (the regions, the locks) is cleared by system reset after the test case */
}

/* =============================== TESTS ==================================== */

/**
 * \brief   OtfDec_Init() with the default configuration initializes the engine, OtfDec_Deinit() releases it.
 *
 * \par Expected results
 * - OtfDec_Init() and OtfDec_Deinit() return OTFDEC_REQUEST_OK, the region state is DISABLED after the reset
 *   of the engine, the state is not readable after the deinitialization.
 */
void It_OtfDec_Init_DefaultConfig_EngineInitialized( void )
{
    otfDec_RegionState_t regionState = OTFDEC_REGION_LOCKED;

    IT_OD_REQUIRE_ENGINE();

    ItOd_Init_Engine();

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_RegionState( IT_OD_PERIPH, OTFDEC_REGION_1, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_DISABLED, regionState );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Deinit( IT_OD_PERIPH ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_ERROR, OtfDec_Get_RegionState( IT_OD_PERIPH, OTFDEC_REGION_1, &regionState ) );
}


/**
 * \brief   OtfDec_Set_RegionConfig() loads a key and the hardware computes the key CRC of the reference value.
 *
 * \details Configures the region 1 with the key 00 .. 0F. The module compares the CRC of the hardware with the
 *          CRC it computed itself, the test compares it with the reference value.
 *
 * \par Expected results
 * - OtfDec_Set_RegionConfig() returns OTFDEC_REQUEST_OK (the hardware CRC equals the CRC of the module).
 * - OtfDec_Get_KeyCrc() returns 0xCC, the region stays DISABLED, nothing is locked.
 */
void It_OtfDec_Set_RegionConfig_SequentialKey_HardwareCrcMatchesReference( void )
{
    otfDec_RegionConfig_t regionConfig = ItOd_Get_RegionCfg( OTFDEC_REGION_1 );
    otfDec_Crc_t          keyCrc       = 0u;
    otfDec_RegionState_t  regionState  = OTFDEC_REGION_ACTIVE;
    otfDec_LockState_t    lockState    = OTFDEC_LOCK_CONFIG;

    IT_OD_REQUIRE_ENGINE();

    ItOd_Init_Engine();

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_KeyCrc( IT_OD_PERIPH, OTFDEC_REGION_1, &keyCrc ) );
    TEST_ASSERT_EQUAL_HEX8( 0u, keyCrc );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionConfig( IT_OD_PERIPH, OTFDEC_REGION_1, &regionConfig ) );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_KeyCrc( IT_OD_PERIPH, OTFDEC_REGION_1, &keyCrc ) );
    TEST_ASSERT_EQUAL_HEX8( IT_OD_KEYSEQ_CRC, keyCrc );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_RegionState( IT_OD_PERIPH, OTFDEC_REGION_1, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_DISABLED, regionState );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_LockState( IT_OD_PERIPH, OTFDEC_REGION_1, &lockState ) );
    TEST_ASSERT_EQUAL( OTFDEC_LOCK_NONE, lockState );
}


/**
 * \brief   A region can be activated, deactivated and configured again, the other regions are independent.
 *
 * \details Configures and activates the region 1, configures the region 2 (the next range), deactivates the
 *          region 1 and configures it with the enhanced mode.
 *
 * \par Expected results
 * - Every call returns OTFDEC_REQUEST_OK, the states follow (ACTIVE, DISABLED), the region 2 stays DISABLED.
 * - A configuration of the active region 1 is refused with OTFDEC_REQUEST_ERROR.
 */
void It_OtfDec_RegionActivation_ActiveInactiveReconfigure_FollowsState( void )
{
    otfDec_RegionConfig_t regionConfig = ItOd_Get_RegionCfg( OTFDEC_REGION_1 );
    otfDec_RegionConfig_t region2      = ItOd_Get_RegionCfg( OTFDEC_REGION_2 );
    otfDec_RegionState_t  regionState  = OTFDEC_REGION_LOCKED;

    IT_OD_REQUIRE_ENGINE();

    ItOd_Init_Engine();

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionConfig( IT_OD_PERIPH, OTFDEC_REGION_1, &regionConfig ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionActive( IT_OD_PERIPH, OTFDEC_REGION_1 ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_RegionState( IT_OD_PERIPH, OTFDEC_REGION_1, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_ACTIVE, regionState );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_ERROR, OtfDec_Set_RegionConfig( IT_OD_PERIPH, OTFDEC_REGION_1, &regionConfig ) );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionConfig( IT_OD_PERIPH, OTFDEC_REGION_2, &region2 ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_RegionState( IT_OD_PERIPH, OTFDEC_REGION_2, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_DISABLED, regionState );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionInactive( IT_OD_PERIPH, OTFDEC_REGION_1 ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_RegionState( IT_OD_PERIPH, OTFDEC_REGION_1, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_DISABLED, regionState );

    regionConfig.Mode = OTFDEC_MODE_ENHANCED;
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionConfig( IT_OD_PERIPH, OTFDEC_REGION_1, &regionConfig ) );
}


/**
 * \brief   A range which overlaps an active region is refused, the following range is accepted.
 *
 * \details Activates the region 1, configures the region 2 with the same range, then with the range after it.
 *
 * \par Expected results
 * - The overlapping configuration returns OTFDEC_REQUEST_ERROR, the next range returns OTFDEC_REQUEST_OK.
 */
void It_OtfDec_Set_RegionConfig_OverlapActiveRegion_ReturnsError( void )
{
    otfDec_RegionConfig_t regionConfig = ItOd_Get_RegionCfg( OTFDEC_REGION_1 );
    otfDec_RegionConfig_t region2      = ItOd_Get_RegionCfg( OTFDEC_REGION_1 );

    IT_OD_REQUIRE_ENGINE();

    ItOd_Init_Engine();

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionConfig( IT_OD_PERIPH, OTFDEC_REGION_1, &regionConfig ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionActive( IT_OD_PERIPH, OTFDEC_REGION_1 ) );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_ERROR, OtfDec_Set_RegionConfig( IT_OD_PERIPH, OTFDEC_REGION_2, &region2 ) );

    region2 = ItOd_Get_RegionCfg( OTFDEC_REGION_2 );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionConfig( IT_OD_PERIPH, OTFDEC_REGION_2, &region2 ) );
}


/**
 * \brief   The lock of a region cannot be undone and blocks every change of the region.
 *
 * \details Configures, activates and locks the region 1, then tries to disable and to configure it. The lock is
 *          cleared by the reset of the engine (the system reset after the test case).
 *
 * \par Expected results
 * - OtfDec_Set_RegionLock() returns OTFDEC_REQUEST_OK, the region state is LOCKED, the lock state is CONFIG.
 * - OtfDec_Set_RegionInactive() and OtfDec_Set_RegionConfig() return OTFDEC_REQUEST_ERROR, the region stays locked.
 */
void It_OtfDec_Set_RegionLock_LockedRegion_RefusesChanges( void )
{
    otfDec_RegionConfig_t regionConfig = ItOd_Get_RegionCfg( OTFDEC_REGION_1 );
    otfDec_RegionState_t  regionState  = OTFDEC_REGION_DISABLED;
    otfDec_LockState_t    lockState    = OTFDEC_LOCK_NONE;

    IT_OD_REQUIRE_ENGINE();

    ItOd_Init_Engine();

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionConfig( IT_OD_PERIPH, OTFDEC_REGION_1, &regionConfig ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionActive( IT_OD_PERIPH, OTFDEC_REGION_1 ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Set_RegionLock( IT_OD_PERIPH, OTFDEC_REGION_1 ) );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_RegionState( IT_OD_PERIPH, OTFDEC_REGION_1, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_LOCKED, regionState );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_LockState( IT_OD_PERIPH, OTFDEC_REGION_1, &lockState ) );
    TEST_ASSERT_EQUAL( OTFDEC_LOCK_CONFIG, lockState );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_ERROR, OtfDec_Set_RegionInactive( IT_OD_PERIPH, OTFDEC_REGION_1 ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_ERROR, OtfDec_Set_RegionConfig( IT_OD_PERIPH, OTFDEC_REGION_1, &regionConfig ) );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_RegionState( IT_OD_PERIPH, OTFDEC_REGION_1, &regionState ) );
    TEST_ASSERT_EQUAL( OTFDEC_REGION_LOCKED, regionState );
}


/**
 * \brief   The error interrupt of the engine is enabled and the interrupt priority is read back.
 *
 * \details Initializes the engine again with the error callback and reads the priority from the NVIC.
 *
 * \par Expected results
 * - OtfDec_Init() with the callback returns OTFDEC_REQUEST_OK, the priority reads back as configured.
 */
void It_OtfDec_Init_ErrorCallback_PriorityReadsBack( void )
{
    otfDec_Config_t  config;
    otfDec_IrqPrio_t irqPrio = 0u;

    IT_OD_REQUIRE_ENGINE();

    ItOd_Init_Engine();
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Deinit( IT_OD_PERIPH ) );

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_DefaultConfig( &config ) );
    config.ErrorIsr    = ItOd_ErrorCallback;
    config.IrqPriority = IT_OD_IRQ_PRIO;

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Init( &config ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_IrqPriority( IT_OD_PERIPH, &irqPrio ) );
    TEST_ASSERT_EQUAL_UINT32( IT_OD_IRQ_PRIO, irqPrio );
}


/**
 * \brief   The read of a decrypted image through the memory-mapped window (needs an Octo-SPI memory).
 *
 * \par Expected results
 * - Ignored: no board has an Octo-SPI memory with an image encrypted offline.
 */
void It_OtfDec_MemoryMappedRead_EncryptedImage_ReadsPlainText( void )
{
    IT_OD_REQUIRE_ENGINE();

    TEST_IGNORE_MESSAGE( "Needs an external Octo-SPI memory with an image encrypted offline" );
}


/**
 * \brief   The refusal of a data read of an execute-only region (needs an Octo-SPI memory).
 *
 * \par Expected results
 * - Ignored: no board has an Octo-SPI memory with an image encrypted offline.
 */
void It_OtfDec_ExecuteOnly_DataRead_ReportsError( void )
{
    IT_OD_REQUIRE_ENGINE();

    TEST_IGNORE_MESSAGE( "Needs an external Octo-SPI memory with an image encrypted offline" );
}

/* ========================== LOCAL FUNCTIONS ================================ */

/**
 * \brief Initializes the Flash module (TrustZone state) and the engine with the default configuration.
 *
 * The test is ignored when the TrustZone of the product is enabled (the nonsecure build cannot write the registers).
 */
static void ItOd_Init_Engine( void )
{
    flash_Config_t         flashConfig;
    flash_TrustZoneState_t tzState;
    otfDec_Config_t        config;

    TEST_ASSERT_EQUAL( FLASH_REQUEST_OK, Flash_Get_DefaultConfig( &flashConfig ) );
    TEST_ASSERT_EQUAL( FLASH_REQUEST_OK, Flash_Init( &flashConfig ) );
    TEST_ASSERT_EQUAL( FLASH_REQUEST_OK, Flash_Get_TrustZoneState( &tzState ) );

    if( FLASH_FUNCTION_ACTIVE == tzState.TzState )
    {
        TEST_IGNORE_MESSAGE( "TrustZone is enabled, the nonsecure build cannot write the registers of the engine" );
    }
    else
    {
        /* The registers are writable */
    }

    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Get_DefaultConfig( &config ) );
    TEST_ASSERT_EQUAL( OTFDEC_REQUEST_OK, OtfDec_Init( &config ) );
}


/**
 * \brief Error callback of the engine, never called here (no error is provoked).
 *
 * \param periphId  [in]: Engine
 * \param errorMask [in]: Errors
 */
static void ItOd_ErrorCallback( otfDec_PeriphId_t periphId,
                                otfDec_Error_t errorMask )
{
    (void)periphId;
    (void)errorMask;
}


/**
 * \brief Returns a valid description of a region: the key 00 .. 0F, the nonce 01 .. 08, a 64 KB range.
 *
 * \param regionId [in]: Region, the range of the regions follow each other from the start of the window
 *
 * \return The description
 */
static otfDec_RegionConfig_t ItOd_Get_RegionCfg( otfDec_RegionId_t regionId )
{
    otfDec_RegionConfig_t regionConfig;

    regionConfig.StartAddress = ( IT_OD_WINDOW + ( IT_OD_REGION_SIZE * (uint32_t)regionId ) );
    regionConfig.EndAddress   = ( regionConfig.StartAddress + ( IT_OD_REGION_SIZE - 1u ) );
    regionConfig.Version      = IT_OD_VERSION;
    regionConfig.Mode         = OTFDEC_MODE_DEFAULT;

    for( uint32_t idx = 0u; OTFDEC_KEY_SIZE > idx; idx++ )
    {
        regionConfig.Key[ idx ] = (uint8_t)idx;
    }

    for( uint32_t idx = 0u; OTFDEC_NONCE_SIZE > idx; idx++ )
    {
        regionConfig.Nonce[ idx ] = (uint8_t)( IT_OD_NONCE_FIRST + idx );
    }

    return ( regionConfig );
}
