import config
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_openai import ChatOpenAI
from langchain_ollama import ChatOllama
from usage_tracker import UsageTracker


class TrackedChain:
    """
    Wrapper around LangChain chains to track token usage.
    This intercepts invoke/batch calls to track the LLM usage within the chain.
    """
    def __init__(self, chain, tracker, provider: str, model: str, component: str):
        object.__setattr__(self, '_chain', chain)
        object.__setattr__(self, '_tracker', tracker)
        object.__setattr__(self, '_provider', provider)
        object.__setattr__(self, '_model', model)
        object.__setattr__(self, '_component', component)
    
    def invoke(self, *args, **kwargs):
        """Wrap invoke to track usage"""
        response = self._chain.invoke(*args, **kwargs)
        # Try to track usage if response has metadata
        # For chains, the final response might be a string, so we need to check
        if hasattr(response, 'usage_metadata') or hasattr(response, 'response_metadata'):
            self._tracker.track_usage(response, self._provider, self._model, self._component)
        return response
    
    def batch(self, *args, **kwargs):
        """Wrap batch to track usage"""
        responses = self._chain.batch(*args, **kwargs)
        # Track each response in the batch
        for response in responses:
            if hasattr(response, 'usage_metadata') or hasattr(response, 'response_metadata'):
                self._tracker.track_usage(response, self._provider, self._model, self._component)
        return responses
    
    def __getattr__(self, name):
        """Delegate all other attribute access to the underlying chain"""
        return getattr(self._chain, name)
    
    def __or__(self, other):
        """Support further chaining"""
        new_chain = self._chain | other
        return TrackedChain(new_chain, self._tracker, self._provider, self._model, self._component)
    
    def __ror__(self, other):
        """Support reverse pipe operator"""
        new_chain = other | self._chain
        return TrackedChain(new_chain, self._tracker, self._provider, self._model, self._component)


from langchain_core.runnables import Runnable

class TrackedLLM(Runnable):
    """
    Wrapper around LangChain LLMs to automatically track token usage.
    This class acts as a transparent proxy to the underlying LLM.
    """
    def __init__(self, llm, provider: str, model: str, component: str = "other"):
        super().__init__()
        # Store these as private attributes to avoid conflicts
        object.__setattr__(self, '_llm', llm)
        object.__setattr__(self, '_provider', provider)
        object.__setattr__(self, '_model', model)
        object.__setattr__(self, '_component', component)
        object.__setattr__(self, '_tracker', UsageTracker())
    
    def invoke(self, input, config=None, **kwargs):
        """
        Override invoke to ensure tracking happens.
        Since we inherit from Runnable, __getattr__ is not called for invoke.
        """
        response = self._llm.invoke(input, config=config, **kwargs)
        
        # Track usage
        if self._tracker:
            self._tracker.track_usage(response, self._provider, self._model, self._component)
            
        return response

    def __getattr__(self, name):
        """Delegate all attribute access to the underlying LLM"""
        return getattr(self._llm, name)
    
    def __setattr__(self, name, value):
        """Delegate all attribute setting to the underlying LLM"""
        setattr(self._llm, name, value)
    
    def __or__(self, other):
        """Support pipe operator (|) for LangChain chains while maintaining tracking"""
        # Create a chain with the underlying LLM
        chain = self._llm | other
        # Wrap the chain to track when it's invoked
        return TrackedChain(chain, self._tracker, self._provider, self._model, self._component)
    
    def __ror__(self, other):
        """Support reverse pipe operator for LangChain chains while maintaining tracking"""
        # Create a chain with the underlying LLM
        chain = other | self._llm
        # Wrap the chain to track when it's invoked
        return TrackedChain(chain, self._tracker, self._provider, self._model, self._component)
    
    def __repr__(self):
        """Return representation of the underlying LLM"""
        return f"TrackedLLM({self._llm!r}, component={self._component!r})"
    
    def __str__(self):
        """Return string representation of the underlying LLM"""
        return str(self._llm)


def get_model(provider_key: str, component: str = "other", track_usage: bool = True):
    """
    Loads a model from a specific provider based on the configuration.
    
    Args:
        provider_key: The provider key (google, openai, ollama, etc.)
        component: The component name for usage tracking (recon, pentest, etc.)
        track_usage: Whether to wrap the model with usage tracking
    """
    conf = config.get_model_config(provider_key)
    
    provider = conf.get("provider", "").lower()
    model_name = conf.get("model")
    api_key = conf.get("api_key")
    base_url = conf.get("base_url")

    if provider in ("google", "gemini"):
        llm = ChatGoogleGenerativeAI(model=model_name, google_api_key=api_key, temperature=0)
    elif provider == "openai":
        llm = ChatOpenAI(model=model_name, api_key=api_key, temperature=0)
    elif provider == "ollama":
        # Disable safety/moderation and increase context for security testing prompts
        llm = ChatOllama(
            model=model_name, 
            base_url=base_url, 
            temperature=0, 
            reasoning=False,
        )
    else:
        raise ValueError(f"Unsupported model provider: {provider}")
    
    # Wrap with usage tracking if requested
    if track_usage:
        return TrackedLLM(llm, provider, model_name, component)
    
    return llm


















