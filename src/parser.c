#include "cutil.h"
#include <cutil.h>
#include <stddef.h>

Result parse_dynamic_path(String dynamic_p, String static_p) {
    string.trim(&static_p);
    string.trim(&dynamic_p);

    String *dynamic_p_stack = NULL;
    Result split_r = string.split(&dynamic_p, "/", CUTIL_STRF_CSTR);
    CUTIL_RESULT_TRY_PTR(dynamic_p_stack, split_r); // TODO: Handle error
    result.destroy(&split_r);

    String *static_p_stack = NULL;
    split_r = string.split(&static_p, "/", CUTIL_STRF_CSTR);
    CUTIL_RESULT_TRY_PTR(static_p_stack, split_r); // TODO: Handle error
    result.destroy(&split_r);

    // TODO: Track indices of dynamic path value with respective key
    String path_builder = string.new("/");
    for (size_t i = 0; i < stack.len(dynamic_p_stack); i++) {
        if (string.has_prefix(&dynamic_p_stack[i], "{",
                              CUTIL_STRF_CSTR | CUTIL_STRF_PRESERVE_SOURCE) &&
            string.has_suffix(&dynamic_p_stack[i], "}",
                              CUTIL_STRF_CSTR | CUTIL_STRF_PRESERVE_SOURCE)) {
            String temp = string.new("/");
            if (string.equals(&path_builder, &temp)) {
                string.destroy(&temp);
                temp = string.sprint("%S", static_p_stack[i]);
            } else {
                string.destroy(&temp);
                temp = string.sprint("%S/%S", path_builder, static_p_stack[i]);
            }
            string.destroy(&path_builder);
            path_builder = temp;
        } else {
            String temp = string.new("/");
            if (string.equals(&path_builder, &temp)) {
                string.destroy(&temp);
                temp = string.sprint("%S", static_p_stack[i]);
            } else {
                string.destroy(&temp);
                temp = string.sprint("%S/%S", path_builder, static_p_stack[i]);
            }
            string.destroy(&path_builder);
            path_builder = temp;
        }

        string.destroy(&dynamic_p_stack[i]);
    }

    while (stack.len(static_p_stack) != 0) {
        string.destroy(&cutil_stack_pop(static_p_stack));
    }

    stack.free(dynamic_p_stack);
    stack.free(static_p_stack);

    if (string.equals(&static_p, &path_builder)) {
        return result.ok_str(path_builder);
    } else {
        string.destroy(&path_builder);
        return result.err("path pattern does not match");
    }
}
