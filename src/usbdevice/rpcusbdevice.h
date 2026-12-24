// Copyright (c) 2018-2021 The Particl Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITVALUTA_USBDEVICE_RPCUSBDEVICE_H
#define BITVALUTA_USBDEVICE_RPCUSBDEVICE_H

class CRPCCommand;
class CRPCTable;

Span<const CRPCCommand> GetDeviceWalletRPCCommands();

void RegisterUSBDeviceRPC(CRPCTable &t);

#endif // BITVALUTA_USBDEVICE_RPCUSBDEVICE_H
