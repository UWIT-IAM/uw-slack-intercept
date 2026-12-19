/* ========================================================================
 * Copyright (c) 2023 The University of Washington
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 * ========================================================================
 */
package edu.washington.idp.intercept.impl;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.LinkedHashSet;
import java.util.Set;

import java.util.function.Predicate;
import jakarta.annotation.Nullable;

import org.opensaml.profile.context.ProfileRequestContext;
import net.shibboleth.profile.context.RelyingPartyContext;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import edu.washington.shibboleth.tools.UWHttpClient;

/**
 * Determines if a warning message should be displayed similar to other warning classes,
 * but this supports flows that force the user to go to Identity.UW to make account updates
 * such as changing their password before being allowed to continue. The essential logic difference
 * is that in this case every access should be intercepted except Identity.UW itself. Thus this class
 * adds a parameter for the entityID of Identity.UW and the requested site; if the requested entityID
 * matches, no warning will be shown regardless of the user's state.
 *
 * The othen change is that the intercept does not block access to Husky OnNet VPN sites. This is
 * because those sites use a simple browser emulation for the log in step that cannot support the
 * full browser experience of Identity.UW. This is supported by passing in the name of a file that
 * contains the list of VPN entityIDs.
 * 
 * The caller must provide the entityID of the Identity.UW site, the filename of the VPN sites,
 * and the name of the group that should be checked for membership in addition to standard parameters.
 *
 */
public class IdentityRedirectIntercept implements Predicate<ProfileRequestContext> {
    
    /** The value to return to indicate that a warning message should be displayed. */
    public static final boolean SHOW_WARNING = true;
    /** The value to return to indicate no warning to display. */
    public static final boolean NO_WARNING = false;

    /** Class logger. */
    private static Logger log = LoggerFactory.getLogger(IdentityRedirectIntercept.class);

    /** Web Client */
    @Nullable private UWHttpClient webClient;
    public void setWebClient(UWHttpClient v) {
       webClient = v;
       log.debug("set webclient");
    }
    public UWHttpClient getWebClient() {
       log.debug("get webclient");
       return (webClient);
    }

    /** GWS base. */
    @Nullable private String gwsUrlbase;
    public void setGwsUrlbase(String v) {
       gwsUrlbase = v;
       log.debug("gwsUrlbase = " + gwsUrlbase);
    }
    
    /** entityID for the identity site **/
    @Nullable private String identityEntityId;
    public void setIdentityEntityId(String identityEntityId) {
        this.identityEntityId = identityEntityId;
        log.debug("identityEntityId = " + identityEntityId);
    }

    /** Filename of vpn sites to exclude from the intercept. */
    @Nullable private String vpnFilename;
    public void setVpnFilename(String vpnFFilename) {
        this.vpnFilename = vpnFFilename;
        log.info("vpnFilename = " + vpnFilename);
    }
    
    /** Group id for the warning group **/
    @Nullable private String warningGroupId;
    public void setWarningGroupId(String warningGroupId) {
        this.warningGroupId = warningGroupId;
        log.debug("warningGroupId = " + warningGroupId);
    }

    /** Last modified time of the allow list file. */
    private long lastModified = 0L;
    
    /** Internal cache of the file contents. */
    private Set<String> cachedVpnSet;

    /** Constructor. */
    public IdentityRedirectIntercept() {
    }

    /**
     * Returns true if a warning should be displayed to the user.
     * Executes a GWS call to see if the user is in a specified group.
     */
    public boolean test(@Nullable final ProfileRequestContext input) {
        try {
            if (input == null) {return false;}
            if (webClient == null) {
                log.error("Misconfigured intercept: caller must set webClient.");
                return NO_WARNING;
            }
            if (gwsUrlbase == null || gwsUrlbase.isEmpty()) {
                log.error("Misconfigured intercept: caller must set gwsUrlbase.");
                return NO_WARNING;
            }
            if (identityEntityId == null || identityEntityId.isEmpty()) {
                log.error("Misconfigured intercept: caller must set identityEntityId.");
                return NO_WARNING;
            }
            if (vpnFilename == null || vpnFilename.isEmpty()) {
                log.error("Misconfigured intercept: caller must set vpnFilename.");
                return NO_WARNING;
            }
            if (warningGroupId == null || warningGroupId.isEmpty()) {
                log.error("Misconfigured intercept: caller must set warningGroupId.");
                return NO_WARNING;
            }
            
            // Extract the requested entityId from the context
            String targetEntityId = null;
            try {
                RelyingPartyContext rpc = (RelyingPartyContext) input.getSubcontext("net.shibboleth.profile.context.RelyingPartyContext");
                targetEntityId = rpc.getRelyingPartyId();
            } catch (Exception e) {
                log.error("RelyingPartyContext not found: ", e);
                return NO_WARNING;
            }
            
            if (identityEntityId.equals(targetEntityId)) {
                //Do not show a warning since the user is going to the identity site.
                return NO_WARNING;
            }

            Set<String> vpnSet = null;
            try {
                vpnSet = getVpnSet();
                if (vpnSet.contains(targetEntityId)) {
                    //Do not show a warning since the user is going to one of the VPN sites.
                    return NO_WARNING;  
                }
            } catch (Exception e) {
                log.error("Could not read allow file.");
                //Continue, noting that we will not be able to detect the VPNs.
            }
            
            // Check for membership in the control group.
            String username = GroupUtils.getUsername(input);
            boolean isInGroup = GroupUtils.getIsInGroup(username, webClient, gwsUrlbase, warningGroupId);
            if (isInGroup) {
                log.info("User " + username + " is in the warning group " + warningGroupId + ".");
                return SHOW_WARNING;
            } else {
                log.debug("User " + username + " is not in the warning group " + warningGroupId + ".");
                return NO_WARNING;
            }
        } catch (Exception e) {
            log.error("Exception executing warning intercept: ", e);
        }
        return NO_WARNING;
    }

    /**
     * Gets the set of VPN RPs. This method checks the timestamp on the file
     * and re-reads the file if it has been modified. This method is synchronized
     * so that only one thread will read the file when needed.
     */
    private synchronized Set<String> getVpnSet() {
        try {
            File vpnFile = new File(this.vpnFilename);
            long fileLastModified = vpnFile.lastModified();
            log.debug("vpnFile = " + vpnFile);
            log.debug("fileLastModified = " + fileLastModified);
            log.debug("this.lastModified = " + this.lastModified);
            if (this.lastModified < fileLastModified) {
                log.debug("Reading vpn file...");
                this.cachedVpnSet = readFile(vpnFile);
                this.lastModified = fileLastModified;
            }
            log.debug("cachedVpnSet.size() = " + this.cachedVpnSet.size());
            for (String site : this.cachedVpnSet) {
                log.debug("site = " + site);
            }
            return this.cachedVpnSet;
        } catch (Exception e) {
            log.error(e.getMessage(), e);
            return new LinkedHashSet<String>();
        }
    }

    private Set<String> readFile(File file) throws Exception {
        Set<String> returnSet = new LinkedHashSet<String>();
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader(file));
            String line = reader.readLine();
            while (line != null) {
                // Ignore comment lines that start with a '#' character.
                if (!line.startsWith("#")) {
                    String trimmedLine = line.trim();
                    // Ignore lines that are only whitespace with no content.
                    if (trimmedLine.length() > 0) {
                        returnSet.add(line.trim());
                    }
                }
                line = reader.readLine();
            }
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Exception ce) {
                    log.error("Error closing file: " + ce.getMessage());
                }
            }
        }
        return returnSet;
    }
}
