#======================== Unit tests configuration ============================#
# Unit tests of OtfDec module. Registered in module CMakeLists.txt by
# UnitTesting_AddPath() and created by UnitTesting_Generate() in "UnitTest"
# build (see EmBi_Platform/CMake/UnitTesting/README.md).
#
# The same test source is built twice: "OtfDec" is the nonsecure state build
# (the project builds), "OtfDecSecure" is the secure state build (the compiler
# defines __ARM_FEATURE_CMSE as 3, the module uses the secure register
# aliases and does not ask the Flash module for the TrustZone state). The
# STM32H503 has no TrustZone, its secure state build is not available.

get_filename_component(OTFDEC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
get_filename_component(MCAL_DIR "${OTFDEC_DIR}/.." ABSOLUTE)

# Tests of the read-back verification use the HW model of RegMem (register value
# which does not stay as written, key CRC of the hardware) - executed serially
# where the model runs in a thread
UnitTesting_Add_Test(
    NAME            OtfDec
    TEST_SOURCE     Test_OtfDec.c
    UUT_SOURCES     ${OTFDEC_DIR}/OtfDec.c
                    ${OTFDEC_DIR}/OtfDec_Reg.c
    MOCK_HEADERS    ${MCAL_DIR}/Rcc/Rcc_Port.h
                    ${MCAL_DIR}/Nvic/Nvic_Port.h
                    ${MCAL_DIR}/Flash/Flash_Port.h
    INCLUDE_DIRS    ${OTFDEC_DIR}
                    ${MCAL_DIR}/Rcc
                    ${MCAL_DIR}/Nvic
                    ${MCAL_DIR}/Flash
    LINK_LIBS       ut_RegMem                           # Registers in host memory
                    ut_CmsisHost                        # CMSIS core intrinsics on host
    FORCE_INCLUDES  ${UNIT_TESTING_CMSIS_HOST_HEADER}   # Replaces cmsis_gcc.h
    HOST_LIBS       Ral_Lib                             # ST LL compiled for host
    COVERAGE_EXCLUDE ".*/Ral/.*"
    RUN_SERIAL
)

if(NOT TARGET_MCU MATCHES "^STM32H503")
    UnitTesting_Add_Test(
        NAME            OtfDecSecure
        TEST_SOURCE     Test_OtfDec.c
        UUT_SOURCES     ${OTFDEC_DIR}/OtfDec.c
                        ${OTFDEC_DIR}/OtfDec_Reg.c
        MOCK_HEADERS    ${MCAL_DIR}/Rcc/Rcc_Port.h
                        ${MCAL_DIR}/Nvic/Nvic_Port.h
                        ${MCAL_DIR}/Flash/Flash_Port.h
        INCLUDE_DIRS    ${OTFDEC_DIR}
                        ${MCAL_DIR}/Rcc
                        ${MCAL_DIR}/Nvic
                        ${MCAL_DIR}/Flash
        DEFINITIONS     __ARM_FEATURE_CMSE=3
        LINK_LIBS       ut_RegMem                           # Registers in host memory
                        ut_CmsisHost                        # CMSIS core intrinsics on host
        FORCE_INCLUDES  ${UNIT_TESTING_CMSIS_HOST_HEADER}   # Replaces cmsis_gcc.h
        HOST_LIBS       Ral_Lib                             # ST LL compiled for host
        COVERAGE_EXCLUDE ".*/Ral/.*"
        RUN_SERIAL
    )
endif()
