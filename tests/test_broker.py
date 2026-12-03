
import asyncio
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():

    # Start our MCP server as a subprocess
    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "broker.main"]
    )

    # Connect the client to the server
    async with stdio_client(server_params) as (read, write):

        async with ClientSession(read, write) as session:

            # Initialize MCP connection
            await session.initialize()

            # Discover available tools
            tools = await session.list_tools()

            print("Available tools:")
            for tool in tools.tools:
                print("-", tool.name)

            # Call our test tool
            result = await session.call_tool(
                "health_check",
                arguments={}
            )

            print("\nHealth check result:")
            for item in result.content:
                if hasattr(item, "text"):
                    print(item.text)


if __name__ == "__main__":
    asyncio.run(main())
