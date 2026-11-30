# Patches generated from exactly ESP-IDF 5.4.2's pinned esp-lwIP sources.
# Do not mutate IDF_PATH; reject drift rather than patching an unknown stack.
set(_lwip_src "$ENV{IDF_PATH}/components/lwip/lwip/src")
set(_lwip_patched_dir "${CMAKE_BINARY_DIR}/patched_lwip")
file(MAKE_DIRECTORY "${_lwip_patched_dir}")
set(_lwip_replacements "")

function(_lwip_patch_begin relpath sha)
    file(SHA256 "${_lwip_src}/${relpath}" _sha)
    if(NOT _sha STREQUAL "${sha}")
        message(FATAL_ERROR "Unrecognized esp-lwIP ${relpath}: patches require audited source")
    endif()
    file(READ "${_lwip_src}/${relpath}" _text)
    set(_lwip_text "${_text}" PARENT_SCOPE)
endfunction()

function(_lwip_replace before after)
    string(FIND "${_lwip_text}" "${before}" _where)
    string(FIND "${_lwip_text}" "${before}" _last REVERSE)
    if(_where EQUAL -1 OR NOT _where EQUAL _last)
        message(FATAL_ERROR "Expected exactly one esp-lwIP match: ${before}")
    endif()
    string(REPLACE "${before}" "${after}" _patched "${_lwip_text}")
    set(_lwip_text "${_patched}" PARENT_SCOPE)
endfunction()

macro(_lwip_patch_end relpath)
    get_filename_component(_name "${relpath}" NAME)
    file(WRITE "${_lwip_patched_dir}/${_name}" "${_lwip_text}")
    list(APPEND _lwip_replacements "${relpath}")
endmacro()

_lwip_patch_begin(api/api_msg.c a793b371032ba38ca5e23fd7fede4c910aea0079ffe612d781109f203eab92a0)
# Shutting down RX after our FIN (LAST_ACK, TIME_WAIT) must detach the netconn.
# Otherwise TF_RXCLOSED makes lwIP free the PCB on the final ACK, or on
# TIME_WAIT expiry/reuse, without err_tcp(); the netconn keeps the stale PCB
# and close() frees it again (tlsf_free "block already marked as free").
_lwip_replace(
"              (tpcb->state == FIN_WAIT_2) ||
              (tpcb->state == CLOSING))) {"
"              (tpcb->state == FIN_WAIT_2) ||
              (tpcb->state == CLOSING) ||
              (tpcb->state == LAST_ACK) ||
              (tpcb->state == TIME_WAIT))) {")
if(CONFIG_PROXY_SHARED_ABORTIVE_CLOSE_TEST)
    _lwip_replace(
        "if ((conn->linger >= 0) && (conn->pcb.tcp->unsent || conn->pcb.tcp->unacked)) {"
        "if ((conn->linger == 0) || ((conn->linger > 0) && (conn->pcb.tcp->unsent || conn->pcb.tcp->unacked))) {")
endif()
_lwip_patch_end(api/api_msg.c)

_lwip_patch_begin(core/tcp.c add731715c74fbcb50f85ce504e32168f93dd66c0d4f8aa42d355227f53fe59d)
# A TIME_WAIT PCB can still carry a netconn whose application has not read
# EOF. Every other PCB free reports through errf; these two did not, leaving
# the netconn with a dangling pointer. ERR_CLSD keeps EOF semantics for recv().
_lwip_replace(
"  if (pcb->state == TIME_WAIT) {
    tcp_pcb_remove(&tcp_tw_pcbs, pcb);
    tcp_free(pcb);
  } else {"
"  if (pcb->state == TIME_WAIT) {
    tcp_err_fn tw_errf = pcb->errf;
    void *tw_arg = pcb->callback_arg;
    tcp_pcb_remove(&tcp_tw_pcbs, pcb);
    tcp_free(pcb);
    TCP_EVENT_ERR(TIME_WAIT, tw_errf, tw_arg, ERR_CLSD);
  } else {")
_lwip_replace(
"    if (pcb_remove) {
      struct tcp_pcb *pcb2;
      tcp_pcb_purge(pcb);
      /* Remove PCB from tcp_tw_pcbs list. */"
"    if (pcb_remove) {
      struct tcp_pcb *pcb2;
      tcp_err_fn tw_errf = pcb->errf;
      void *tw_arg = pcb->callback_arg;
      tcp_pcb_purge(pcb);
      /* Remove PCB from tcp_tw_pcbs list. */")
_lwip_replace(
"      pcb2 = pcb;
      pcb = pcb->next;
      tcp_free(pcb2);
    } else {
      prev = pcb;
      pcb = pcb->next;
    }
  }
}"
"      pcb2 = pcb;
      pcb = pcb->next;
      tcp_free(pcb2);
      TCP_EVENT_ERR(TIME_WAIT, tw_errf, tw_arg, ERR_CLSD);
    } else {
      prev = pcb;
      pcb = pcb->next;
    }
  }
}")
_lwip_patch_end(core/tcp.c)

get_target_property(_lwip_sources ${lwip_lib} SOURCES)
set(_new_sources "")
foreach(_rel IN LISTS _lwip_replacements)
    set(_count_${_rel} 0)
endforeach()
foreach(_source IN LISTS _lwip_sources)
    set(_replaced_by "")
    foreach(_rel IN LISTS _lwip_replacements)
        string(REPLACE "." "\\." _pattern "${_rel}")
        if(_source MATCHES "(^|/)lwip/src/${_pattern}$")
            set(_replaced_by "${_rel}")
        endif()
    endforeach()
    if(_replaced_by)
        get_filename_component(_name "${_replaced_by}" NAME)
        list(APPEND _new_sources "${_lwip_patched_dir}/${_name}")
        math(EXPR _count_${_replaced_by} "${_count_${_replaced_by}}+1")
    else()
        list(APPEND _new_sources "${_source}")
    endif()
endforeach()
foreach(_rel IN LISTS _lwip_replacements)
    if(NOT _count_${_rel} EQUAL 1)
        message(FATAL_ERROR "Expected one lwIP ${_rel} source, found ${_count_${_rel}}")
    endif()
endforeach()
set_property(TARGET ${lwip_lib} PROPERTY SOURCES "${_new_sources}")
