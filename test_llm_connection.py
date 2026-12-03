from llm_client import ask_model, get_provider_status

if __name__ == "__main__":
    status = get_provider_status()
    print("Provider:", status["provider"])
    print("Model:", status["model"])
    print("Endpoint:", status["base_url"])
    print("Connecting...")

    try:
        answer = ask_model("Reply with exactly: AI Security Connection Successful")
        print("\nModel response:\n", answer)
        print("\nConnection test completed.")
    except Exception as exc:
        print("\nConnection failed:")
        print(type(exc).__name__, str(exc))
        raise
