from pydantic import BaseModel
from typing import Optional

class Log(BaseModel):
    ip: str
    event: str
    user: Optional[str] = None
    endpoint: Optional[str] = None
    status: Optional[int] = None
