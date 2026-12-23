/*
 * Empty stand-in for gtest/gtest_prod.h.  The tests are not built, so
 * the FRIEND_TEST macro only needs to keep the declarations legal.
 */

#pragma once

#define FRIEND_TEST(test_case_name, test_name) friend class test_case_name##_##test_name##_Test
