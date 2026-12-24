# Update manager

Update manager processes desired status from Aos cloud, downloads update images, and schedules update according to
update policy.

It implements the following interfaces:

* [aos::cm::updatemanager::UpdateManagerItf](itf/updatemanager.hpp) - implements main update manager functionality.

It requires the following interfaces:

* [aos::cm::updatemanager::SenderItf](itf/sender.hpp) - sends unit status message to Aos cloud;
* [aos::cm::launcher::LauncherItf](../launcher/itf/launcher.hpp) - runs the desired instances;
* [aos::instancestatusprovider::ProviderItf](../../common/instancestatusprovider/itf/instancestatusprovider.hpp) -
  provides the instances scheduled by the CM launcher;
* [aos::statushandler::ProviderItf](../../common/statushandler/itf/statushandler.hpp) - provides the instances
  statuses of the unit.

```mermaid
classDiagram
    class UpdateManager ["aos::cm::updatemanager::UpdateManager"] {
    }

    class UpdateManagerItf ["aos::cm::updatemanager::UpdateManagerItf"] {
        <<interface>>
    }

    class SenderItf ["aos::cm::updatemanager::SenderItf"] {
        <<interface>>
    }

    UpdateManager ..|> UpdateManagerItf

    UpdateManager ..> SenderItf
```

## Instances statuses

The instances statuses are taken from the status handler, which is updated by the nodes and the CM launcher. The update
manager subscribes to the status handler: the unit status is updated on each instance status change, and the changes
wake up the update waiting for the active instances.

When the launcher returns from `RunInstances`, the status handler contains the statuses of all instances. The update
waits until no instance is in the `eActivating` state. If some instances are still activating after `mWaitActiveTimeout`
of the config (10 minutes by default), the update considers them failed with the `eTimeout` error, see
[Items recovery](#items-recovery). Component instances are not failed by the timeout: they are activated by their
runtimes, which may take longer, for example to reboot the node. The listeners are not notified when an instance is
removed from all lists, for example when its node is disconnected, so the statuses are also re-read every 10 seconds,
and are re-read before the instances are considered failed.

The status handler removes the statuses of a disconnected node, for example while the node reboots to activate a
component. Before the waiting is finished, the instances that the status handler doesn't have are taken from the CM
launcher, which keeps the last known statuses of this node. So the update waits until the node reports the activation
result.

A new desired status cancels the update waiting for the instances: the waiting is interrupted without failing the items,
and the update of the new desired status is started.

The status handler calls the listeners with its update lock held, and the launcher and the node info provider call the
status handler with their own locks held. So the listener only sets the events under a separate lock, which is never
held while other modules are called.

Whether the desired instances require an update is checked against the instances of the CM launcher. The status handler
removes the statuses of a disconnected node, while the launcher keeps the instances scheduled to this node. Otherwise,
each desired status would run the instances while any node is disconnected.

## Items recovery

After waiting for the instances to become active, the instances are checked per update item, using the item ID and
version:

* if at least one instance has the `eIntegrity` error, the item state is not changed, even if the other instances are
  failed. The item is recovered by the changed instances statuses;
* otherwise, if all the instances are failed, the item is set to `eFailed` with the error of the first one;
* otherwise, the item state is not changed.

The items are never set to `eFailed` with the `eIntegrity` error: the instances statuses report it.

The recovery is started only by changed instances statuses that contain an instance failed with the `eIntegrity` error,
reported by the nodes or set by the CM launcher, for example during an update or after the SM or CM restart. The
recovery starts in the update thread when no update is running, so the changes made during an update start it after the
update. The items of the current desired status are recovered. A desired status that requires no update becomes the
current one and is stored if it differs from the current one (the protocol part is not compared). After a restart, the
stored desired status is used, so the items are recovered offline as well.

The update starts in the `eRecovering` state:

* the items to recover are found by the current instances statuses: the `eInstalled` items with an instance failed with
  the `eIntegrity` error. They are installed again: the image manager validates the blobs of a stored item and downloads
  the missing or corrupted ones;
* the update goes to the `eLaunching` state, which runs all the instances again, to `eWaitingActive` and `eFinalizing`.

The instances statuses changed by the recovery itself don't start the recovery again: if the instances fail again with
the `eIntegrity` error, the items stay installed and the failed instances are reported in the unit status. The recovery
is tried again by the next instances statuses change, for example after the SM restart. The recovery can be canceled
the same way as the install, and it is resumed after a restart in the `eRecovering` state.
