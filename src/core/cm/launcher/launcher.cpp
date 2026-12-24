/*
 * Copyright (C) 2025 EPAM Systems, Inc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <core/common/tools/logger.hpp>

#include "launcher.hpp"

namespace aos::cm::launcher {

/***********************************************************************************************************************
 * Static
 **********************************************************************************************************************/

class ShouldRebalanceVisitor : public StaticVisitor<bool> {
public:
    Res Visit(const SystemQuotaAlert& alert) const
    {
        return alert.mState == QuotaAlertStateEnum::eRaise || alert.mState == QuotaAlertStateEnum::eContinue;
    }

    template <typename T>
    Res Visit(const T& alert) const
    {
        (void)alert;
        return false;
    }
};

/***********************************************************************************************************************
 * Public
 **********************************************************************************************************************/

Error Launcher::Init(AllocatorItf& allocator, const Config& config,
    nodeinfoprovider::NodeInfoProviderItf& nodeInfoProvider, InstanceRunnerItf& runner,
    common::imagemanager::ItemInfoProviderItf& itemInfoProvider, oci::OCISpecItf& ociSpec,
    unitconfig::NodeConfigProviderItf& nodeConfigProvider, storagestate::StorageStateItf& storageState,
    MonitoringProviderItf& monitorProvider, alerts::AlertsProviderItf& alertsProvider,
    iamclient::IdentProviderItf& identProvider, IdentifierPoolValidator gidValidator,
    IdentifierPoolValidator uidValidator, StorageItf& storage, SenderItf& sender,
    statushandler::HandlerItf& statusHandler)
{
    LOG_DBG() << "Init Launcher";

    mAllocator          = &allocator;
    mConfig             = config;
    mStorage            = &storage;
    mNodeInfoProvider   = &nodeInfoProvider;
    mRunner             = &runner;
    mNodeConfigProvider = &nodeConfigProvider;
    mStorageState       = &storageState;
    mMonitorProvider    = &monitorProvider;
    mAlertsProvider     = &alertsProvider;
    mIdentProvider      = &identProvider;
    mSender             = &sender;
    mStatusHandler      = &statusHandler;

    auto err = mInstanceManager.Init(
        allocator, config, itemInfoProvider, storageState, ociSpec, gidValidator, uidValidator, storage);
    if (!err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    mImageInfoProvider.Init(allocator, itemInfoProvider, ociSpec);

    mRunRequestsLoader.Init(allocator, storage, mInstanceManager, mImageInfoProvider);
    mNodeManager.Init(allocator, *mNodeInfoProvider, *mNodeConfigProvider, *mRunner, mOverrideEnvVarsProcessor);
    mBalancer.Init(allocator, mInstanceManager, mImageInfoProvider, mNodeManager, *mMonitorProvider, *mRunner);

    err = mOverrideEnvVarsProcessor.Init(config, storage, sender, *this);
    if (!err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    return ErrorEnum::eNone;
}

Error Launcher::Start()
{
    auto notifyStatuses = DeferRelease([this]() { NotifyInstancesStatusesChanged(); });

    LockGuard balancingLock {mBalancingMutex};
    LockGuard updateLock {mUpdateMutex};

    LOG_DBG() << "Start Launcher";

    mIsRunning                = true;
    mIsOverrideEnvVarsChanged = false;

    // Start managers.
    if (auto err = mInstanceManager.Start(); !err.IsNone()) {
        return err;
    }

    if (auto err = mNodeManager.Start(); !err.IsNone()) {
        return err;
    }

    // Subscribe to providers.
    if (auto err = mNodeInfoProvider->SubscribeListener(*this); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    if (auto err = mIdentProvider->SubscribeListener(*this); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    StaticArray<AlertTag, 1> alertTags;

    (void)alertTags.PushBack(AlertTagEnum::eSystemQuotaAlert);

    if (auto err = mAlertsProvider->SubscribeListener(alertTags, *this); !err.IsNone()) {
        return err;
    }

    // Set initial subjects list.
    auto subjects = MakeUnique<SubjectArray>(mAllocator);
    if (!subjects) {
        return AOS_ERROR_WRAP(ErrorEnum::eNoMemory);
    }

    if (auto err = mIdentProvider->GetSubjects(*subjects); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    if (auto [_, err] = mInstanceManager.SetSubjects(*subjects); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    // Load run requests.
    if (auto err = mRunRequestsLoader.Load(); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    // Load SM data for active instances.
    if (auto err = mBalancer.LoadSMDataForActiveInstances(); !err.IsNone()) {
        LOG_ERR() << "Can't load SM data for active instances" << Log::Field(err);
    }

    // Load env vars overrides and start TTL check timer; flag an update if some expired while offline.
    if (auto [changed, err] = mOverrideEnvVarsProcessor.Start(); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    } else {
        mIsOverrideEnvVarsChanged = changed;
    }

    // Start process updates thread.
    mDisableProcessUpdates = false;
    mUpdatedNodes.Clear();
    mNewSubjects.SetValue(*subjects); // Check subjects after startup.

    UpdateInstanceStatuses();

    // The stored instances that are not scheduled to any node are reported as unassigned until the first balancing.
    mFailedNodes.Clear();

    if (auto err = SetUnassignedInstancesStatuses(); !err.IsNone()) {
        LOG_ERR() << "Can't set unassigned instances statuses" << Log::Field(err);
    }

    ProcessNotScheduledInstances();

    if (auto err = mWorkerThread.Run([this](void*) { ProcessUpdate(); }); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    return ErrorEnum::eNone;
}

Error Launcher::Stop()
{
    UniqueLock updateLock {mUpdateMutex};

    LOG_DBG() << "Stop Launcher";

    // Finish monitoring thread.
    mIsRunning             = false;
    mDisableProcessUpdates = false;
    mAlertReceived         = false;
    mUpdatedNodes.Clear();
    mNewSubjects.Reset();
    mInstanceStatuses.Clear();
    mChangedInstanceStatuses.Clear();

    if (auto err = mProcessUpdatesCondVar.NotifyAll(); !err.IsNone()) {
        LOG_ERR() << "Can't notify process updates" << Log::Field(AOS_ERROR_WRAP(err));
    }

    if (auto err = mAllNodesConnectedCondVar.NotifyAll(); !err.IsNone()) {
        LOG_ERR() << "Can't notify nodes connected" << Log::Field(AOS_ERROR_WRAP(err));
    }

    // Unsubscribe from providers.
    if (auto err = mIdentProvider->UnsubscribeListener(*this); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    if (auto err = mAlertsProvider->UnsubscribeListener(*this); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    if (auto err = mNodeInfoProvider->UnsubscribeListener(*this); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    // Stop managers.
    if (auto err = mInstanceManager.Stop(); !err.IsNone()) {
        return err;
    }

    if (auto err = mNodeManager.Stop(); !err.IsNone()) {
        return err;
    }

    if (auto err = mOverrideEnvVarsProcessor.Stop(); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    (void)updateLock.Unlock();

    if (auto err = mWorkerThread.Join(); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    return ErrorEnum::eNone;
}

Error Launcher::RunInstances(const Array<RunInstanceRequest>& requests)
{
    auto notifyStatuses = DeferRelease([this]() { NotifyInstancesStatusesChanged(); });

    UniqueLock balancingLock {mBalancingMutex};
    UniqueLock updateLock {mUpdateMutex};

    // Disable process updates for the duration of balancing.
    mDisableProcessUpdates    = true;
    auto enableNodeMonitoring = DeferRelease(this, [](Launcher* self) {
        self->mDisableProcessUpdates = false;
        if (auto err = self->mProcessUpdatesCondVar.NotifyAll(); !err.IsNone()) {
            LOG_ERR() << "Can't notify process updates" << Log::Field(AOS_ERROR_WRAP(err));
        }
    });

    LOG_INF() << "Run instances" << Log::Field("numRequests", requests.Size());

    for (const auto& request : requests) {
        LOG_INF() << "Run instance request" << Log::Field("itemID", request.mItemID)
                  << Log::Field("type", request.mUpdateItemType) << Log::Field("version", request.mVersion)
                  << Log::Field("indexDigest", request.mIndexDigest)
                  << Log::Field("numInstances", request.mNumInstances);
    }

    if (auto err = mRunRequestsLoader.Save(requests); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    WaitAllNodesConnected(updateLock);

    if (!mIsRunning) {
        return AOS_ERROR_WRAP(ErrorEnum::eCanceled);
    }

    if (auto err = BalanceInstances(false); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    return ErrorEnum::eNone;
}

Error Launcher::GetInstancesStatuses(Array<InstanceStatus>& statuses)
{
    LockGuard updateLock {mUpdateMutex};

    if (auto err = statuses.Assign(mInstanceStatuses); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    return ErrorEnum::eNone;
}

Error Launcher::SubscribeListener(instancestatusprovider::ListenerItf& listener)
{
    LockGuard lock {mListenersMutex};

    LOG_DBG() << "Subscribe instance status listener";

    if (auto err = mInstanceStatusListeners.PushBack(&listener); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    return ErrorEnum::eNone;
}

Error Launcher::UnsubscribeListener(instancestatusprovider::ListenerItf& listener)
{
    LockGuard lock {mListenersMutex};

    LOG_DBG() << "Unsubscribe instance status listener";

    auto count = mInstanceStatusListeners.Remove(&listener);

    return count == 0 ? AOS_ERROR_WRAP(ErrorEnum::eNotFound) : ErrorEnum::eNone;
}

Error Launcher::OverrideEnvVars(const OverrideEnvVarsRequest& envVars)
{
    LOG_DBG() << "Override env vars";

    // Don't hold mUpdateMutex: the listener takes it, which would deadlock.
    auto [_, err] = mOverrideEnvVarsProcessor.OverrideEnvVars(envVars);

    return err;
}

/***********************************************************************************************************************
 * Private
 **********************************************************************************************************************/

void Launcher::UpdateInstanceStatuses()
{
    const auto& activeInstances      = mInstanceManager.GetActiveInstances();
    const auto& persistentComponents = mInstanceManager.GetPersistentComponents();
    const auto  totalSize            = activeInstances.Size() + persistentComponents.Size();

    // Copy old statuses.
    auto oldInstanceStatuses = MakeUnique<StaticArray<InstanceStatus, cMaxNumInstances>>(mAllocator);
    if (!oldInstanceStatuses) {
        LOG_ERR() << "Failed to allocate old instance statuses" << Log::Field(AOS_ERROR_WRAP(ErrorEnum::eNoMemory));

        return;
    }

    if (auto err = oldInstanceStatuses->Assign(mInstanceStatuses); !err.IsNone()) {
        LOG_ERR() << "Failed to copy old instance statuses" << Log::Field(AOS_ERROR_WRAP(err));

        return;
    }

    // Keep current statuses.
    bool changed = mInstanceStatuses.Size() != totalSize;

    if (auto err = mInstanceStatuses.Resize(totalSize); !err.IsNone()) {
        LOG_ERR() << "Failed to resize instance statuses array" << Log::Field(AOS_ERROR_WRAP(err));

        return;
    }

    for (size_t i = 0; i < activeInstances.Size(); ++i) {
        const auto& newStatus = activeInstances[i]->GetStatus();

        if (mInstanceStatuses[i] != newStatus) {
            changed              = true;
            mInstanceStatuses[i] = newStatus;
        }
    }

    for (size_t i = 0; i < persistentComponents.Size(); ++i) {
        const auto& newStatus = persistentComponents[i];
        const auto  index     = activeInstances.Size() + i;

        if (mInstanceStatuses[index] != newStatus) {
            changed                  = true;
            mInstanceStatuses[index] = newStatus;
        }
    }

    if (!changed) {
        return;
    }

    // Add new statuses to the changed statuses, the listeners are notified after the launcher lock is released.
    for (const auto& status : mInstanceStatuses) {
        if (oldInstanceStatuses->Contains(status)) {
            continue;
        }

        LOG_INF() << "Instance status changed" << Log::Field("instance", static_cast<const InstanceIdent&>(status))
                  << Log::Field("persistent", status.mPersistent) << Log::Field("nodeID", status.mNodeID)
                  << Log::Field("runtimeID", status.mRuntimeID) << Log::Field("manifestDigest", status.mManifestDigest)
                  << Log::Field("state", status.mState) << Log::Field(status.mError);

        auto changedStatus = mChangedInstanceStatuses.FindIf([&status](const InstanceStatus& item) {
            return static_cast<const InstanceIdent&>(item) == static_cast<const InstanceIdent&>(status)
                && item.mVersion == status.mVersion;
        });

        if (changedStatus != mChangedInstanceStatuses.end()) {
            *changedStatus = status;

            continue;
        }

        if (auto err = mChangedInstanceStatuses.PushBack(status); !err.IsNone()) {
            LOG_ERR() << "Failed to add changed status" << Log::Field(AOS_ERROR_WRAP(err));

            return;
        }
    }
}

void Launcher::NotifyInstancesStatusesChanged()
{
    // Serializes the notifications to deliver the changed statuses in order.
    LockGuard lock {mListenersMutex};

    UniquePtr<StaticArray<InstanceStatus, cMaxNumInstances>> changedStatuses;

    {
        LockGuard updateLock {mUpdateMutex};

        if (mChangedInstanceStatuses.IsEmpty()) {
            return;
        }

        changedStatuses = MakeUnique<StaticArray<InstanceStatus, cMaxNumInstances>>(mAllocator);
        if (!changedStatuses) {
            LOG_ERR() << "Failed to allocate changed statuses" << Log::Field(AOS_ERROR_WRAP(ErrorEnum::eNoMemory));

            return;
        }

        if (auto err = changedStatuses->Assign(mChangedInstanceStatuses); !err.IsNone()) {
            LOG_ERR() << "Failed to copy changed statuses" << Log::Field(AOS_ERROR_WRAP(err));

            return;
        }

        mChangedInstanceStatuses.Clear();
    }

    for (auto& listener : mInstanceStatusListeners) {
        listener->OnInstancesStatusesChanged(*changedStatuses);
    }
}

Error Launcher::BalanceInstances(bool rebalance)
{
    LOG_DBG() << "Balance instances" << Log::Field("rebalance", rebalance);

    // Create instances from run requests.
    auto instances = MakeUnique<StaticArray<SharedPtr<Instance>, cMaxNumInstances>>(mAllocator);
    if (!instances) {
        return AOS_ERROR_WRAP(ErrorEnum::eNoMemory);
    }

    mRunRequestsLoader.CreateInstances(mNodeManager.GetNodes(), *instances);

    if (auto err = mBalancer.BalanceInstances(*instances, rebalance); !err.IsNone()) {
        UpdateInstanceStatuses();

        return AOS_ERROR_WRAP(err);
    }

    auto err = SendScheduledInstances();

    UpdateInstanceStatuses();

    if (!err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    return ErrorEnum::eNone;
}

Error Launcher::SendScheduledInstances()
{
    // The unassigned instances of the previous balancing are replaced even if there are no unassigned instances now.
    mFailedNodes.Clear();

    if (auto err = SetUnassignedInstancesStatuses(); !err.IsNone()) {
        LOG_ERR() << "Can't set unassigned instances statuses" << Log::Field(err);
    }

    // The nodes report the statuses of the instances scheduled to them before they accept the run request.
    auto runErr = mNodeManager.SendScheduledInstances(mInstanceManager.GetActiveInstances(), mFailedNodes);

    // The failed nodes don't report the statuses of the instances scheduled to them.
    if (!mFailedNodes.IsEmpty()) {
        if (auto err = SetUnassignedInstancesStatuses(); !err.IsNone()) {
            LOG_ERR() << "Can't set unassigned instances statuses" << Log::Field(err);
        }
    }

    return runErr;
}

bool Launcher::UpdateFailedNodes(const Array<StaticString<cIDLen>>& resentNodes, const Array<NodeRunError>& failedNodes)
{
    // The connected nodes resent without an error run their scheduled instances and report the statuses again.
    auto isResent = [this, &resentNodes, &failedNodes](const NodeRunError& node) {
        if (!resentNodes.Contains(node.mNodeID)
            || failedNodes.ContainsIf([&node](const NodeRunError& failed) { return failed.mNodeID == node.mNodeID; })) {
            return false;
        }

        return mNodeManager.GetNodes().ContainsIf([&node](const Node& updatedNode) {
            return updatedNode.GetInfo().mNodeID == node.mNodeID && updatedNode.IsConnected();
        });
    };

    bool changed = mFailedNodes.RemoveIf(isResent) != 0;

    for (const auto& failedNode : failedNodes) {
        changed = true;

        if (auto it = mFailedNodes.FindIf(
                [&failedNode](const NodeRunError& node) { return node.mNodeID == failedNode.mNodeID; });
            it != mFailedNodes.end()) {
            it->mError = failedNode.mError;

            continue;
        }

        if (auto err = mFailedNodes.PushBack(failedNode); !err.IsNone()) {
            LOG_ERR() << "Can't add failed node" << Log::Field("nodeID", failedNode.mNodeID)
                      << Log::Field(AOS_ERROR_WRAP(err));
        }
    }

    return changed;
}

Error Launcher::SetUnassignedInstancesStatuses()
{
    auto statuses = MakeUnique<StaticArray<InstanceStatus, cMaxNumInstances>>(mAllocator);
    if (!statuses) {
        return AOS_ERROR_WRAP(ErrorEnum::eNoMemory);
    }

    for (const auto& instance : mInstanceManager.GetActiveInstances()) {
        const auto& nodeID = instance->GetInfo().mNodeID;

        if (nodeID.IsEmpty()) {
            if (auto err = statuses->PushBack(instance->GetStatus()); !err.IsNone()) {
                return AOS_ERROR_WRAP(err);
            }

            statuses->Back().mNodeID = "";

            continue;
        }

        auto failedNode = mFailedNodes.FindIf([&nodeID](const NodeRunError& node) { return node.mNodeID == nodeID; });
        if (failedNode == mFailedNodes.end()) {
            continue;
        }

        if (auto err = statuses->PushBack(instance->GetStatus()); !err.IsNone()) {
            return AOS_ERROR_WRAP(err);
        }

        auto& status = statuses->Back();

        status.mNodeID    = "";
        status.mRuntimeID = "";
        status.mState     = aos::InstanceStateEnum::eFailed;
        status.mError     = failedNode->mError;
    }

    LOG_DBG() << "Set unassigned instances statuses" << Log::Field("count", statuses->Size());

    if (auto err = mStatusHandler->SetUnassignedInstancesStatuses(*statuses); !err.IsNone()) {
        return AOS_ERROR_WRAP(err);
    }

    return ErrorEnum::eNone;
}

void Launcher::ProcessUpdate()
{
    while (true) {
        WaitProcessUpdates();

        auto notifyStatuses = DeferRelease([this]() { NotifyInstancesStatusesChanged(); });

        UniqueLock balancingLock {mBalancingMutex};
        UniqueLock updateLock {mUpdateMutex};

        if (!mIsRunning) {
            return;
        }

        bool doRebalance = ProcessRebalanceRequests();

        // On override env vars change resend all nodes: the nodes restart the instances with changed env vars.
        bool forceResend = ProcessOverrideEnvVarsChange();

        // Resend instances.
        ResendUpdatedNodesInstances(doRebalance, forceResend);

        // Rebalance.
        if (doRebalance) {
            mForceRebalance = false;

            if (auto err = BalanceInstances(true); !err.IsNone()) {
                LOG_ERR() << "Rebalancing failed" << Log::Field(AOS_ERROR_WRAP(err));
            }
        }
    }
}

void Launcher::WaitProcessUpdates()
{
    UniqueLock updateLock {mUpdateMutex};

    auto hasProcessUpdates = [this]() {
        return (!mUpdatedNodes.IsEmpty() || mNewSubjects.HasValue() || mAlertReceived || !mIsRunning
                   || mIsNodeInfoChanged || mIsOverrideEnvVarsChanged || mForceRebalance)
            && !mDisableProcessUpdates;
    };

    if (auto err = mProcessUpdatesCondVar.Wait(updateLock, hasProcessUpdates); !err.IsNone()) {
        LOG_ERR() << "Can't wait for process updates" << Log::Field(AOS_ERROR_WRAP(err));
    }

    WaitAllNodesConnected(updateLock);
}

bool Launcher::ProcessRebalanceRequests()
{
    // Update subjects.
    bool doRebalance = mForceRebalance;

    if (mNewSubjects.HasValue()) {
        Error err;

        Tie(doRebalance, err) = mInstanceManager.SetSubjects(mNewSubjects.GetValue());
        if (!err.IsNone()) {
            LOG_ERR() << "Failed to set subjects" << Log::Field(AOS_ERROR_WRAP(err));
        }

        mNewSubjects.Reset();
    }

    // Process received alert
    if (mAlertReceived) {
        mAlertReceived = false;
        doRebalance    = true;
    }

    // Process node info changed.
    if (mIsNodeInfoChanged) {
        mIsNodeInfoChanged = false;
        doRebalance        = true;
    }

    return doRebalance;
}

bool Launcher::ProcessOverrideEnvVarsChange()
{
    if (!mIsOverrideEnvVarsChanged) {
        return false;
    }

    mIsOverrideEnvVarsChanged = false;

    for (const auto& node : mNodeManager.GetNodes()) {
        if (auto pushErr = PushUnique(mUpdatedNodes, node.GetInfo().mNodeID); !pushErr.IsNone()) {
            LOG_ERR() << "Failed to add node to updated nodes" << Log::Field(AOS_ERROR_WRAP(pushErr));
        }
    }

    return true;
}

void Launcher::ResendUpdatedNodesInstances(bool doRebalance, bool forceResend)
{
    if (mUpdatedNodes.IsEmpty()) {
        return;
    }

    if (!doRebalance) {
        auto failedNodes = MakeUnique<StaticArray<NodeRunError, cMaxNumNodes>>(mAllocator);
        if (!failedNodes) {
            LOG_ERR() << "Failed to resend instances" << Log::Field(AOS_ERROR_WRAP(ErrorEnum::eNoMemory));

            return;
        }

        auto err = mNodeManager.ResendInstances(
            mUpdatedNodes, mInstanceManager.GetActiveInstances(), mInstanceManager, *failedNodes, forceResend);
        if (!err.IsNone()) {
            LOG_ERR() << "Failed to resend instances" << Log::Field(AOS_ERROR_WRAP(err));
        }

        // The failed nodes don't report the statuses of the instances scheduled to them. The nodes failed since the
        // last balancing are kept until they are resent successfully. If the resend fails before sending to any node,
        // the failed nodes are kept as they are.
        if ((err.IsNone() || !failedNodes->IsEmpty()) && UpdateFailedNodes(mUpdatedNodes, *failedNodes)) {
            if (auto setErr = SetUnassignedInstancesStatuses(); !setErr.IsNone()) {
                LOG_ERR() << "Can't set unassigned instances statuses" << Log::Field(setErr);
            }
        }
    } else {
        LOG_DBG() << "Rebalancing will be performed, skip resending instances";
    }

    mUpdatedNodes.Clear();
}

void Launcher::WaitAllNodesConnected(UniqueLock<Mutex>& lock)
{
    auto allNodesConnected = [this]() {
        auto notConnected = [](const Node& node) {
            return !node.IsConnected() && node.GetInfo().mState == NodeStateEnum::eProvisioned;
        };

        return !mNodeManager.GetNodes().ContainsIf(notConnected) || !mIsRunning;
    };

    if (auto err = mAllNodesConnectedCondVar.Wait(lock, allNodesConnected); !err.IsNone()) {
        LOG_ERR() << "Can't wait for nodes connected" << Log::Field(AOS_ERROR_WRAP(err));
    }
}

void Launcher::ProcessNotScheduledInstances()
{
    bool hasNotScheduledInstance = mInstanceManager.GetActiveInstances().ContainsIf(
        [](const SharedPtr<Instance>& instance) { return instance->GetInfo().mNodeID.IsEmpty(); });

    mForceRebalance = hasNotScheduledInstance;

    if (auto err = mProcessUpdatesCondVar.NotifyAll(); !err.IsNone()) {
        LOG_ERR() << "Can't notify process updates" << Log::Field(AOS_ERROR_WRAP(err));
    }
}

Error Launcher::OnInstanceStatusReceived(const InstanceStatus& status)
{
    LOG_INF() << "Instance status received" << Log::Field("instance", static_cast<const InstanceIdent&>(status))
              << Log::Field("persistent", status.mPersistent) << Log::Field("nodeID", status.mNodeID)
              << Log::Field("runtimeID", status.mRuntimeID) << Log::Field("manifestDigest", status.mManifestDigest)
              << Log::Field("state", status.mState) << Log::Field(status.mError);

    auto notifyStatuses = DeferRelease([this]() { NotifyInstancesStatusesChanged(); });

    LockGuard updateLock {mUpdateMutex};

    if (auto err = mInstanceManager.UpdateStatus(status); !err.IsNone()) {
        return err;
    }

    UpdateInstanceStatuses();

    return ErrorEnum::eNone;
}

Error Launcher::OnNodeInstancesStatusesReceived(const String& nodeID, const Array<InstanceStatus>& statuses)
{
    LOG_INF() << "Node instances statuses received" << Log::Field("nodeID", nodeID)
              << Log::Field("numStatuses", statuses.Size());

    for (const auto& status : statuses) {
        LOG_INF() << "Node instance status received"
                  << Log::Field("instance", static_cast<const InstanceIdent&>(status))
                  << Log::Field("persistent", status.mPersistent) << Log::Field("runtimeID", status.mRuntimeID)
                  << Log::Field("manifestDigest", status.mManifestDigest) << Log::Field("state", status.mState)
                  << Log::Field(status.mError);
    }

    auto notifyStatuses = DeferRelease([this]() { NotifyInstancesStatusesChanged(); });

    LockGuard updateLock {mUpdateMutex};

    if (!mIsRunning) {
        return ErrorEnum::eNone;
    }

    Error firstErr;

    if (auto err = mInstanceManager.UpdateRunningInstances(nodeID, statuses); !err.IsNone() && firstErr.IsNone()) {
        firstErr = err;
    }

    if (auto err = mNodeManager.NotifyNodeStatusReceived(nodeID); !err.IsNone() && firstErr.IsNone()) {
        firstErr = err;
    }

    if (auto err = mOverrideEnvVarsProcessor.AddStatuses(nodeID, statuses); !err.IsNone() && firstErr.IsNone()) {
        firstErr = err;
    }

    if (!firstErr.IsNone()) {
        return firstErr;
    }

    mOverrideEnvVarsProcessor.SendStatuses();

    UpdateInstanceStatuses();

    if (auto err = PushUnique(mUpdatedNodes, nodeID); !err.IsNone()) {
        LOG_ERR() << "Failed to add node ID to updated nodes" << Log::Field(AOS_ERROR_WRAP(err));

        return AOS_ERROR_WRAP(err);
    }

    if (auto err = mProcessUpdatesCondVar.NotifyAll(); !err.IsNone()) {
        LOG_ERR() << "Can't notify process updates" << Log::Field(AOS_ERROR_WRAP(err));
    }

    // Node is not connected untill it receives instance statuses.
    // So, we need to trigger notification for waiting nodes after we handled statuses.
    if (auto err = mAllNodesConnectedCondVar.NotifyAll(); !err.IsNone()) {
        LOG_ERR() << "Can't notify nodes connected" << Log::Field(AOS_ERROR_WRAP(err));
    }

    return ErrorEnum::eNone;
}

void Launcher::OnNodeInfoChanged(const UnitNodeInfo& info)
{
    LOG_DBG() << "Node info changed" << Log::Field("nodeID", info.mNodeID);

    UniqueLock updateLock {mUpdateMutex};

    if (mNodeManager.UpdateNodeInfo(info)) {
        mIsNodeInfoChanged = true;

        if (auto err = mProcessUpdatesCondVar.NotifyAll(); !err.IsNone()) {
            LOG_ERR() << "Can't notify process updates" << Log::Field(AOS_ERROR_WRAP(err));
        }
    }

    // SM sends its instances statuses before the SM info, so the node may become connected on the connection status
    // change only, which isn't reported as a node info change.
    if (auto err = mAllNodesConnectedCondVar.NotifyAll(); !err.IsNone()) {
        LOG_ERR() << "Can't notify nodes connected" << Log::Field(AOS_ERROR_WRAP(err));
    }
}

Error Launcher::OnAlertReceived(const AlertVariant& alert)
{
    LOG_DBG() << "Alert received" << Log::Field("alert", alert.ApplyVisitor(GetAlertTagVisitor()));

    UniqueLock updateLock {mUpdateMutex};

    if (!alert.ApplyVisitor(ShouldRebalanceVisitor())) {
        return ErrorEnum::eNone;
    }

    mAlertReceived = true;

    if (auto err = mProcessUpdatesCondVar.NotifyAll(); !err.IsNone()) {
        LOG_ERR() << "Can't notify process updates" << Log::Field(AOS_ERROR_WRAP(err));
    }

    return ErrorEnum::eNone;
}

void Launcher::SubjectsChanged(const Array<StaticString<cIDLen>>& subjects)
{
    LOG_DBG() << "Subjects changed";

    LockGuard updateLock {mUpdateMutex};

    mNewSubjects.EmplaceValue(subjects);

    if (auto err = mProcessUpdatesCondVar.NotifyAll(); !err.IsNone()) {
        LOG_ERR() << "Can't notify process updates" << Log::Field(AOS_ERROR_WRAP(err));
    }
}

void Launcher::OnOverrideEnvVarsChanged()
{
    LockGuard updateLock {mUpdateMutex};

    mIsOverrideEnvVarsChanged = true;

    if (auto err = mProcessUpdatesCondVar.NotifyAll(); !err.IsNone()) {
        LOG_ERR() << "Can't notify process updates" << Log::Field(AOS_ERROR_WRAP(err));
    }
}

} // namespace aos::cm::launcher
