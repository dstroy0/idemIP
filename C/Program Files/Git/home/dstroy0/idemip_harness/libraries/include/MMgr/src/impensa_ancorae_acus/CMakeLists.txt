# MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
#
# Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
# negotiated commercial licensing contract or an educator's license issued to you personally.

# The lookup and one profile. impensa_ancorae_acus.c holds the lookup, and the profile file holds the table it
# reads. The four not in use are not in the image. None of the five puts a 256 byte
# copy of itself into every module that asks what a byte costs.
#
# The macro MMGR_ANCORAE_FORMA in impensa_ancorae_acus.h selects the table, and each other profile file compiles
# to no table. The option of the same name names one profile: generic, english, uri, inet or route. It compiles
# that profile file alone and gives the macro the same profile. With no option, all five compile, and the macro
# selects the table from mmgr_settings.h, or else takes generic.
set(_formae generic english uri inet route)
if(DEFINED MMGR_ANCORAE_FORMA)
  string(TOLOWER "${MMGR_ANCORAE_FORMA}" _forma)
  if(NOT _forma IN_LIST _formae)
    message(FATAL_ERROR "MMgr: MMGR_ANCORAE_FORMA is ${MMGR_ANCORAE_FORMA}, and it must be one of ${_formae}")
  endif()
  set(_profiles impensa_ancorae_acus_${_forma}.c)
else()
  set(_profiles "")
  foreach(_one IN LISTS _formae)
    list(APPEND _profiles impensa_ancorae_acus_${_one}.c)
  endforeach()
endif()

mmgr_add_module(impensa_ancorae_acus
  SOURCES impensa_ancorae_acus.c ${_profiles}
)

# PUBLIC, as the capabilities are in MMgrModule.cmake: a suite that links the module sees the profile it compiled
if(DEFINED MMGR_ANCORAE_FORMA)
  string(TOUPPER "${_forma}" _forma_macro)
  set(_targets "")
  foreach(entry IN LISTS MMGR_ENVIRONMENTS)
    mmgr_env_name("${entry}" env defs)
    list(APPEND _targets mmgr_impensa_ancorae_acus_${env})
  endforeach()
  if(MMGR_DEVICE)
    list(APPEND _targets mmgr_impensa_ancorae_acus_device)
  endif()
  foreach(target IN LISTS _targets)
    target_compile_definitions(${target} PUBLIC MMGR_ANCORAE_FORMA=MMGR_ANCORAE_FORMA_${_forma_macro})
  endforeach()
endif()
