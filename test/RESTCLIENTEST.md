# Testing with the REST Client

Open extensions > REST Client > Settings (Gear Icon) > Environment Variables > Edit in settings.json

Add the follow variables from your default-env.json

```
    "rest-client.environmentVariables": {
        "$shared": {
            "mcp_btpUser" : "",
            "mcp_btpPassword" : "",
            "mcp_xsuaaHost" : "",
            "mcp_xsuaaClientId" : "sb-mcp!b1234",
            "mcp_xsuaaClientSecret" : "XXXX",
            "mcp_xsuaaClientCredentialsHash" : "XXXX"
        }
    },
```