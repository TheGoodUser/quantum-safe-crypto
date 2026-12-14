#pragma once

#include <string>

// Returns 0 if every round trip succeeded, 2 otherwise.
int run_demo(const std::string& text, bool pause, bool color);
