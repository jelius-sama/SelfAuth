#include "cutil.h"
#include "shim.h"
#include <stddef.h>

const PathParamNamespace PathParam = {
    .create = path_param_create,
    .insert = path_param_insert,
    .destroy = path_param_destroy,
    .get = path_param_get,
};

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

    void *path_param = PathParam.create();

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

            String key = string.new("{");
            string.cut_prefix(&dynamic_p_stack[i], &key,
                              CUTIL_STRF_CONSUME | CUTIL_STRF_PRESERVE_SOURCE);
            string.cut_suffix(&key, "}", CUTIL_STRF_CSTR);
            PathParam.insert(path_param, key,
                             string.sprint("%S", static_p_stack[i]));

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
        string.destroy(&path_builder);
        return result.ok_ptr(path_param);
    } else {
        PathParam.destroy(path_param);
        string.destroy(&path_builder);
        return result.err("path pattern does not match");
    }
}
