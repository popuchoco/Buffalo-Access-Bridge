"""Compatibility facade for profile and lifecycle APIs.

Implementation is split by responsibility across profile_data, channels,
ssh, and telnet. Keep these re-exports stable for existing callers.
"""

from .profile_data import (
    ChannelSpec,
    DeviceProfile,
    ProfileError,
    SshPamEmptyPasswordSpec,
    SshRootLoginSpec,
    find_matching_profile,
    load_profile,
)
from .channels import disable_channel, enable_channel
from .ssh import reset_ssh_root_password, restore_ssh_root_password
from .telnet import restore_telnet_login

__all__ = [
    "ChannelSpec",
    "DeviceProfile",
    "ProfileError",
    "SshPamEmptyPasswordSpec",
    "SshRootLoginSpec",
    "disable_channel",
    "enable_channel",
    "find_matching_profile",
    "load_profile",
    "reset_ssh_root_password",
    "restore_ssh_root_password",
    "restore_telnet_login",
]
