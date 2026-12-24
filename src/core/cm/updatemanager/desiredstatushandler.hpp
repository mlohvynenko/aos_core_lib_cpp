/*
 * Copyright (C) 2025 EPAM Systems, Inc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef AOS_CORE_CM_UPDATEMANAGER_DESIREDSTATUSHANDLER_HPP_
#define AOS_CORE_CM_UPDATEMANAGER_DESIREDSTATUSHANDLER_HPP_

#include <core/cm/imagemanager/itf/imagemanager.hpp>
#include <core/cm/launcher/itf/launcher.hpp>
#include <core/common/consts.hpp>
#include <core/common/iamclient/itf/nodehandler.hpp>
#include <core/common/imagemanager/itf/itemstatusprovider.hpp>
#include <core/common/instancestatusprovider/itf/instancestatusprovider.hpp>
#include <core/common/statushandler/itf/statushandler.hpp>
#include <core/common/tools/memory.hpp>
#include <core/common/tools/thread.hpp>
#include <core/common/types/desiredstatus.hpp>

#include "config.hpp"
#include "itf/storage.hpp"
#include "unitstatushandler.hpp"

namespace aos::cm::updatemanager {

/** @addtogroup cm Communication Manager
 *  @{
 */

/**
 * Desired status handler.
 */
class DesiredStatusHandler : private aos::statushandler::ListenerItf {
public:
    /**
     * Initializes desired status handler.
     *
     * @param allocator allocator to use for temporary objects.
     * @param config update manager config.
     * @param nodeHandler node handler.
     * @param unitConfig unit config interface.
     * @param imageManager image manager.
     * @param itemStatusProvider item status provider.
     * @param launcher launcher interface.
     * @param launcherStatusProvider launcher instances status provider.
     * @param statusProvider instances status provider.
     * @param unitStatusHandler unit status handler.
     * @param storage storage interface.
     * @return Error.
     */
    Error Init(AllocatorItf& allocator, const Config& config, iamclient::NodeHandlerItf& nodeHandler,
        unitconfig::UnitConfigItf& unitConfig, imagemanager::ImageManagerItf& imageManager,
        common::imagemanager::ItemStatusProviderItf& itemStatusProvider, launcher::LauncherItf& launcher,
        instancestatusprovider::ProviderItf& launcherStatusProvider, aos::statushandler::ProviderItf& statusProvider,
        UnitStatusHandler& unitStatusHandler, StorageItf& storage);

    /**
     * Starts desired status handler.
     *
     * @return Error.
     */
    Error Start();

    /**
     * Stops desired status handler.
     *
     * @return Error.
     */
    Error Stop();

    /**
     * Processes desired status.
     *
     * @param desiredStatus desired status.
     * @return Error.
     */
    Error ProcessDesiredStatus(const DesiredStatus& desiredStatus);

private:
    // Listeners are not notified when an instance is removed from all lists, so the statuses are re-read periodically.
    static constexpr auto cWaitActiveCheckPeriod = Time::cSeconds * 10;

    // aos::statushandler::ListenerItf implementation
    void OnInstanceStatusChanged(const InstanceStatus& status) override;

    Error RunThread();
    void  Run();
    void  RunUpdate(UniqueLock<Mutex>& lock);
    void  NotifyEvent();
    Error WaitEvent();
    Error WaitEvent(const Duration& timeout);
    bool  IsIntegrityCheckRequired();
    void  ClearIntegrityCheckRequired();
    void  LogDesiredStatus(const DesiredStatus& desiredStatus) const;
    void  SetState(const UpdateState& state);
    Error InstallUpdateItems();
    Error RecoverItems();
    void  AddInstallTask(const UpdateItemInfo& item);
    void  FailActivatingInstances(Array<InstanceStatus>& instancesStatuses) const;
    void  SetItemsFailed(const Array<InstanceStatus>& instancesStatuses);
    Error GetIntegrityFailedItems(Array<const UpdateItemInfo*>& items);
    void  StoreDesiredStatus(const DesiredStatus& desiredStatus);
    void  InstallItem(const UpdateItemInfo& item);
    void  RemoveItem(const UpdateItemStatus& itemStatus);
    Error InstallDesiredStatus();
    Error LaunchInstances();
    Error WaitInstancesActive();
    Error FinalizeUpdate();
    void  StartUpdate(const UpdateState& state = UpdateStateEnum::eDownloading);
    void  CancelUpdate();
    bool  IsUpdateRequired(const DesiredStatus& desiredStatus) const;
    bool  IsUpdateItemsRequired(const DesiredStatus& desiredStatus) const;
    bool  IsUpdateInstancesRequired(const DesiredStatus& desiredStatus) const;

    RetWithError<bool> GetWaitedInstancesStatuses(
        Array<InstanceStatus>& statuses, Array<InstanceStatus>& launcherStatuses);

    iamclient::NodeHandlerItf*                   mNodeHandler {};
    unitconfig::UnitConfigItf*                   mUnitConfig {};
    imagemanager::ImageManagerItf*               mImageManager {};
    common::imagemanager::ItemStatusProviderItf* mItemStatusProvider {};
    launcher::LauncherItf*                       mLauncher {};
    instancestatusprovider::ProviderItf*         mLauncherStatusProvider {};
    aos::statushandler::ProviderItf*             mStatusProvider {};
    UnitStatusHandler*                           mUnitStatusHandler {};
    StorageItf*                                  mStorage {};

    Mutex                                                      mMutex;
    Thread<>                                                   mThread;
    ThreadPool<cMaxNumConcurrentItems, cMaxNumUpdateItems * 2> mThreadPool;
    DesiredStatus                                              mCurrentDesiredStatus;
    DesiredStatus                                              mPendingDesiredStatus;

    bool        mIsRunning {};
    bool        mHasPendingDesiredStatus {};
    bool        mCancelCurrentUpdate {};
    UpdateState mUpdateState {};

    // The status handler calls the instances statuses listener with its update lock held, and the launcher and node
    // info provider call the status handler with their own locks held. As mMutex is held while the launcher and node
    // info provider are called, the listener doesn't take it: it takes only mEventMutex, which is never held while
    // other modules are called.
    Mutex               mEventMutex;
    ConditionalVariable mEventCondVar;
    bool                mEventPending {};
    bool                mIntegrityCheckRequired {};

    Duration      mWaitActiveTimeout {};
    AllocatorItf* mAllocator {};
};

/** @}*/

} // namespace aos::cm::updatemanager

#endif
