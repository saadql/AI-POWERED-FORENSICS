# Rapport d'investigation â€” qwen2.5:3b

- Date : 2026-12-30 16:07:02
- ModÃ¨le : qwen2.5:3b
- DurÃ©e : 179.06 secondes
- SHA-256 des preuves : A27CC9429DACB28D18C59281C690F0C3BFEAAC72D7E9821F86182657C8B4B31D
- SHA-256 du prompt : 5ACE543E728A5DB48A3D3A76E4FD57631B4D665E9CD39F102C41FFD4086DF592
- TempÃ©rature : 0
- Seed : 42
- Contexte demandÃ© : 8192 tokens

---
Based on the logs you've provided, here are the key points related to local account creation and changes, as well as changes to the Local Administrators group:

### Local Account Creation and Changes

1. **Initial Creation and Deletion of Local Account:**
   - **Event ID 48:** A local account named `support` was created and then deleted.
   - **Event ID 51:** Another local account named `support` was created.
   - **Event ID 52:** The `support` account was set to have a default value (likely a password or other settings).
   - **Event ID 53:** The `sqlsvc` account was created.
   - **Event ID 54:** The `sqlsvc` account was set to have a default value.
   - **Event ID 55:** The `support` account was removed from the Local Administrators group.
   - **Event ID 56:** The `support` account was added back to the Local Administrators group.
   - **Event ID 57:** The `support` account was removed from the Local Administrators group again.
   - **Event ID 58:** The `support` account was deleted.
   - **Event ID 59:** The `support` account was created again.
   - **Event ID 60:** The `support` account was deleted again.
   - **Event ID 61:** The `support` account was deleted again.
   - **Event ID 62:** The `support` account was created again.
   - **Event ID 63:** The `support` account was set to have a default value again.

2. **Changes to the Local Administrators Group:**
   - **Event ID 55:** The `support` account was added to the Local Administrators group.
   - **Event ID 56:** The `support` account was added to the Local Administrators group again.
   - **Event ID 57:** The `support` account was added to the Local Administrators group again.
   - **Event ID 58:** The `support` account was removed from the Local Administrators group.
   - **Event ID 59:** The `support` account was added to the Local Administrators group again.
   - **Event ID 60:** The `support` account was removed from the Local Administrators group again.
   - **Event ID 61:** The `support` account was removed from the Local Administrators group again.
   - **Event ID 62:** The `support` account was added to the Local Administrators group again.
   - **Event ID 63:** The `support` account was added to the Local Administrators group again.

### Summary

- The `support` account was created, deleted, and modified multiple times.
- The `sqlsvc` account was created and modified.
- The `support` account was added and removed from the Local Administrators group multiple times.

### Potential Concerns

- The frequent creation and deletion of the `support` account, along with its modifications, could indicate an attempt to create a persistent backdoor or to evade detection.
- The frequent addition and removal from the Local Administrators group could be part of a script or process that needs to manage user permissions dynamically.

### Recommendations

- **Monitor the `support` account closely:** Look for any unusual activity or changes in the account's permissions.
- **Review the Local Administrators group:** Ensure that only authorized users are added to this group.
- **Check for suspicious PowerShell or other scripts:** The `powershell.exe` process is often used for malicious activities, so monitor its activity for any suspicious behavior.
- **Audit Local Administrator changes:** Ensure that changes to the Local Administrators group are authorized and documented.

If you have any specific questions or need further analysis on any of these points, feel free to ask!
