#pragma once

#include <string>

namespace tv {

// "Allow control over NetBird": off by default, changed only by a local admin
// request. Stored in settings.json as netbirdControlEnabled.
bool loadNetBirdControlEnabled();
bool saveNetBirdControlEnabled(bool enabled, std::string* err = nullptr);

} // namespace tv
