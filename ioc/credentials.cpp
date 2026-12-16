/*
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 *
 * Author George S. McIntyre <george@level-n.com>, 2023
 *
 */

#include <asLib.h>
#include <dbAccess.h>
#include <epicsAssert.h>

#include <utilpvt.h>

#include "credentials.h"

namespace pvxs {
namespace ioc {

/**
 * eg.
 * "username"  implies "ca/" prefix
 * "krb/principle"
 * "role/groupname"
 *
 * @param clientCredentials
 */

Credentials::Credentials(const server::ClientCredentials& clientCredentials) {
    SockAddr addr(clientCredentials.peer);
    addr.setPort(0);
    host = std::string(SB()<<addr.map6to4());

    // "ca" style credentials
    if (clientCredentials.method == "ca") {
        auto pos = clientCredentials.account.find_last_of('/');
        if (pos == std::string::npos) {
            cred.emplace_back(clientCredentials.account);
        } else {
            cred.emplace_back(clientCredentials.account.substr(pos + 1));
        }
    } else {
        cred.emplace_back(SB() << clientCredentials.method << '/' << clientCredentials.account);
    }

    if(asActive) {
        for (const auto& role: clientCredentials.roles()) {
            cred.emplace_back(SB() << "role/" << role);
        }
    } else {
        // NOTE: skipping roles() lookup when asLib is not, and never will be, loaded.
        // if asActive is found to be false after asInit() is called during iocInit(),
        // then asLib can never be activated, and the roles list will never be used.
        // So there is no loss of security to skip this somewhat expensive roles lookup.
        //
        // As of epics-base 7.0.14...
        //  asInit() is called before initHookAfterScanInit.
        //  interruptAccept is set after initHookAtIocRun
        //  the QSRV Server is called during initHookAfterIocRunning.
        //  no Credentials should be created until a client connects.
        if(!interruptAccept)
            throw std::logic_error("Credentials created too early");
    }
}
} // pvxs
} // ioc
