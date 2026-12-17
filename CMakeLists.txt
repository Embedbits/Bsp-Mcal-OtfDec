# Template version: 0.0.1
# Sets the version of CMakeLists.txt file.
# Never, under any circumstances, change this line. It is used by
# the module generation script to identify the template version.

#======================== Library configuration ===============================#
# Publicly included directories to provide headers include
set( OtfDec_PublicIncludeDirs

)


# Privately included directories to provide headers include
set( OtfDec_PrivateIncludeDirs
    ${CMAKE_CURRENT_SOURCE_DIR}
)


# Source files list for current library generation
set( OtfDec_SourceFiles
    OtfDec.c
    OtfDec_Reg.c
)


# List of public header files provided by the current library
set( OtfDec_PublicHeaders
    OtfDec_Types.h
    OtfDec_Port.h
)


# List of dependent libraries that are publicly used by the current library
set( OtfDec_PublicDependentLibs
    Ral_Lib
)


# List of dependent libraries that are privately used by the current library
set( OtfDec_PrivateDependentLibs
    Rcc_Lib
    Nvic_Lib
    Flash_Lib
)


#========================== Library generation ================================#
# Create library
add_library(OtfDec_Lib STATIC ${OtfDec_SourceFiles})


# Include necessary libraries to the target
target_link_libraries( OtfDec_Lib
    PUBLIC
        ${OtfDec_PublicDependentLibs}
    PRIVATE
        ${OtfDec_PrivateDependentLibs}
)


# Set public headers directory path in build folder
set(PUBLIC_HEADERS_DIR ${CMAKE_CURRENT_BINARY_DIR}/PublicHeaders)

# Generates the public headers directory in build folder
file(MAKE_DIRECTORY ${PUBLIC_HEADERS_DIR})

# Process all public headers
foreach(PublicHeader IN LISTS OtfDec_PublicHeaders)

    # Copy (or configure) only the public header there
    configure_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/${PublicHeader}
        ${PUBLIC_HEADERS_DIR}/${PublicHeader}
        COPYONLY
    )

endforeach()


# Set include directories for the created target
target_include_directories( OtfDec_Lib
    PUBLIC
        $<BUILD_INTERFACE:${PUBLIC_HEADERS_DIR}>
        $<INSTALL_INTERFACE:include>
        ${OtfDec_PublicIncludeDirs}
    PRIVATE
        ${OtfDec_PrivateIncludeDirs}
)


# Print status message
message(STATUS "OtfDec_Lib library created")

#========================= Documentation configuration ========================#
if(DOXYGEN_AVAILABLE STREQUAL "ON")
    Doxygen_AddPath("${CMAKE_CURRENT_SOURCE_DIR}/")
endif()

#========================= Unit tests configuration ===========================#
if(UNIT_TESTING_AVAILABLE STREQUAL "ON")
    UnitTesting_AddPath("${CMAKE_CURRENT_SOURCE_DIR}/Tests/UnitTests")
endif()

#===================== Integration tests configuration ========================#
if(INTEGRATION_TESTING_AVAILABLE STREQUAL "ON")
    IntegrationTesting_AddPath("${CMAKE_CURRENT_SOURCE_DIR}/Tests/IntegrationTests")
endif()
