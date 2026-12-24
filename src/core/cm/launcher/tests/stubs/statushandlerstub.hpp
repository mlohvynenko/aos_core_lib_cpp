/*
 * Copyright (C) 2026 EPAM Systems, Inc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef AOS_CM_LAUNCHER_STUBS_STATUSHANDLERSTUB_HPP_
#define AOS_CM_LAUNCHER_STUBS_STATUSHANDLERSTUB_HPP_

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <vector>

#include <core/cm/statushandler/itf/statushandler.hpp>

namespace aos::cm::statushandler {

/**
 * Status handler stub: keeps the statuses of unassigned instances set by the launcher.
 */
class StatusHandlerStub : public HandlerItf {
public:
    Error SetUnassignedInstancesStatuses(const Array<InstanceStatus>& statuses) override
    {
        std::lock_guard lock {mMutex};

        mUnassignedStatuses.assign(statuses.begin(), statuses.end());
        ++mNumSetUnassigned;

        mCondVar.notify_all();

        return ErrorEnum::eNone;
    }

    template <typename P>
    bool WaitUnassignedStatuses(P match, std::chrono::milliseconds timeout) const
    {
        std::unique_lock lock {mMutex};

        return mCondVar.wait_for(lock, timeout, [&]() { return match(mUnassignedStatuses); });
    }

    std::vector<InstanceStatus> GetUnassignedStatuses() const
    {
        std::lock_guard lock {mMutex};

        return mUnassignedStatuses;
    }

    size_t GetNumSetUnassigned() const
    {
        std::lock_guard lock {mMutex};

        return mNumSetUnassigned;
    }

private:
    mutable std::mutex              mMutex;
    mutable std::condition_variable mCondVar;
    std::vector<InstanceStatus>     mUnassignedStatuses;
    size_t                          mNumSetUnassigned {};
};

} // namespace aos::cm::statushandler

#endif
