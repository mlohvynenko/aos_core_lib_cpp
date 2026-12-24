/*
 * Copyright (C) 2025 EPAM Systems, Inc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef AOS_CORE_CM_LAUNCHER_ITF_LAUNCHER_HPP_
#define AOS_CORE_CM_LAUNCHER_ITF_LAUNCHER_HPP_

#include <core/common/types/instance.hpp>

#include <core/cm/launcher/itf/types.hpp>

namespace aos::cm::launcher {

/** @addtogroup cm Communication Manager
 *  @{
 */

/**
 * Instance launcher interface.
 */
class LauncherItf {
public:
    /**
     * Destructor.
     */
    virtual ~LauncherItf() = default;

    /**
     * Schedules and runs instances.
     *
     * The instances statuses are provided by the status handler: the nodes report the statuses of the instances
     * scheduled to them, and the launcher sets the statuses of the instances that are not scheduled to any node.
     *
     * @param instances instances info.
     * @return Error.
     */
    virtual Error RunInstances(const Array<RunInstanceRequest>& instances) = 0;
};

/** @}*/

} // namespace aos::cm::launcher

#endif
